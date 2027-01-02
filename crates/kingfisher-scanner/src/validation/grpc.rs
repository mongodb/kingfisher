use std::{
    collections::BTreeMap,
    io::{Read, Write},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use http::{HeaderMap, HeaderValue, StatusCode, header::HeaderName};
use kingfisher_rules::liquid::{self, Object};
use kingfisher_rules::liquid_filters::TemplateWorkBudget;

use super::http_client::{self, Url};
use super::limits::{NetworkLimits, effective_timeout};
use super::raw::{DeadlineIo, connect_rustls_stream};

const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FRAME_DATA: u8 = 0x0;
const H2_FRAME_HEADERS: u8 = 0x1;
const H2_FRAME_RST_STREAM: u8 = 0x3;
const H2_FRAME_SETTINGS: u8 = 0x4;
const H2_FRAME_PING: u8 = 0x6;
const H2_FRAME_GOAWAY: u8 = 0x7;
const H2_FRAME_WINDOW_UPDATE: u8 = 0x8;
const H2_FRAME_CONTINUATION: u8 = 0x9;

const H2_FLAG_ACK: u8 = 0x1;
const H2_FLAG_END_STREAM: u8 = 0x1;
const H2_FLAG_END_HEADERS: u8 = 0x4;
const H2_FLAG_PADDED: u8 = 0x8;
const H2_FLAG_PRIORITY: u8 = 0x20;

const MAX_GRPC_RESPONSE_BYTES: usize = 1 << 20;

/// Result of a gRPC unary call over HTTP/2.
pub struct GrpcCallResult {
    pub http_status: StatusCode,
    /// Response headers + trailers merged into one map.
    pub headers: HeaderMap,
    pub body_bytes: Vec<u8>,
}

fn header_map_from_templates(
    templates: &BTreeMap<String, String>,
    parser: &liquid::Parser,
    globals: &Object,
    budget: &mut TemplateWorkBudget,
) -> Result<HeaderMap> {
    let mut out = HeaderMap::new();
    for (k, v_template) in templates {
        // Header names in YAML are expected to be static.
        let name = HeaderName::from_bytes(k.as_bytes())
            .with_context(|| format!("Invalid header name in GrpcValidation: '{k}'"))?;

        let tmpl = parser
            .parse(v_template)
            .map_err(|_| anyhow!("Failed to parse gRPC header template '{k}'"))?;
        let rendered = budget
            .render(&tmpl, globals)
            // Liquid's outer FilterChain can attach evaluated secret inputs to errors.
            .map_err(|_| anyhow!("Failed to render gRPC header template '{k}'"))?;

        let value = HeaderValue::from_str(&rendered)
            .with_context(|| format!("Invalid header value for '{k}'"))?;
        out.append(name, value);
    }
    Ok(out)
}

/// Execute a single unary gRPC request over HTTP/2 and return headers + trailers.
///
/// This is intentionally low-level so that rules can validate gRPC-only APIs
/// without pretending they are REST endpoints.
pub async fn grpc_unary_call(
    url: &Url,
    headers: HeaderMap,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<GrpcCallResult> {
    let url = url.clone();
    http_client::spawn_blocking_future(move || grpc_unary_call_sync(&url, headers, body, timeout))
        .await
}

/// Synchronous counterpart to [`grpc_unary_call`].
#[doc(hidden)]
pub fn grpc_unary_call_sync(
    url: &Url,
    headers: HeaderMap,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<GrpcCallResult> {
    grpc_unary_call_with_policy_sync(url, headers, body, timeout, false)
}

pub(crate) fn grpc_unary_call_with_policy_sync(
    url: &Url,
    headers: HeaderMap,
    body: Vec<u8>,
    timeout: Duration,
    allow_internal_ips: bool,
) -> Result<GrpcCallResult> {
    let scheme = url.scheme();
    if scheme != "https" {
        return Err(anyhow!("gRPC validation only supports https URLs, got: {scheme}"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL is missing host: {url}"))?
        .trim_matches(|c| c == '[' || c == ']');
    let port = url.port_or_known_default().unwrap_or(443);

    let eff_timeout = effective_timeout(timeout);
    let deadline = eff_timeout.map(|t| Instant::now() + t);
    let connect_timeout = eff_timeout.map(|t| t.min(Duration::from_secs(5)));

    let pinned_addrs =
        super::http_validation::resolve_host_addresses_sync(host, port, allow_internal_ips)
            .map_err(|e| anyhow!("{e}"))?;
    let tcp = http_client::connect_tcp_with_timeout(&pinned_addrs, connect_timeout)
        .context("Failed to connect to gRPC host")?;
    let _ = tcp.set_read_timeout(eff_timeout);
    let _ = tcp.set_write_timeout(eff_timeout);

    let authority_host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    let authority = match url.port() {
        Some(p) => format!("{authority_host}:{p}"),
        None => authority_host,
    };
    let path_and_query = &url[kingfisher_core::url::Position::BeforePath..];

    let cfg = http_client::build_rustls_h2_client_config(false);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("Invalid TLS server name: {host}"))?;
    let tls = connect_rustls_stream(cfg, server_name, tcp, deadline)
        .context("Failed to complete HTTP/2 TLS handshake")?;
    let mut bounded_tls = DeadlineIo::new(tls, deadline);

    let mut hdr_pairs: Vec<(String, String)> = Vec::with_capacity(headers.len());
    for (k, v) in headers.iter() {
        let val = v.to_str().context("gRPC header value is not valid ASCII")?;
        hdr_pairs.push((k.as_str().to_string(), val.to_string()));
    }

    h2_unary_exchange(&mut bounded_tls, scheme, &authority, path_and_query, &hdr_pairs, &body)
}

fn h2_write_frame<W: Write>(
    w: &mut W,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<()> {
    let len = payload.len();
    if len > 0x00ff_ffff {
        bail!("HTTP/2 frame payload too large");
    }
    let header = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        frame_type,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    w.write_all(&header)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

fn h2_read_frame<R: Read>(r: &mut R, unlimited_response: bool) -> Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).context("Failed to read HTTP/2 frame header")?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if !unlimited_response && len > MAX_GRPC_RESPONSE_BYTES {
        bail!("gRPC validation response exceeded size limit");
    }
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).context("Failed to read HTTP/2 frame payload")?;
    }
    Ok((frame_type, flags, stream_id, payload))
}

const H2_DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
const MAX_HPACK_TABLE_SIZE: usize = 4_096;
const MAX_HPACK_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_HPACK_HEADERS: usize = 128;
const MAX_HPACK_DECODED_BYTES: usize = 64 * 1024;

fn h2_write_header_block<W: Write>(w: &mut W, stream_id: u32, hblock: &[u8]) -> Result<()> {
    let mut chunks = hblock.chunks(H2_DEFAULT_MAX_FRAME_SIZE).peekable();
    let first = chunks.next().unwrap_or(&[]);
    let first_flags = if chunks.peek().is_none() { H2_FLAG_END_HEADERS } else { 0 };
    h2_write_frame(w, H2_FRAME_HEADERS, first_flags, stream_id, first)?;
    while let Some(chunk) = chunks.next() {
        let flags = if chunks.peek().is_none() { H2_FLAG_END_HEADERS } else { 0 };
        h2_write_frame(w, H2_FRAME_CONTINUATION, flags, stream_id, chunk)?;
    }
    Ok(())
}

fn h2_write_data_frames<W: Write>(w: &mut W, stream_id: u32, body: &[u8]) -> Result<()> {
    if body.is_empty() {
        return h2_write_frame(w, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream_id, &[]);
    }
    let mut chunks = body.chunks(H2_DEFAULT_MAX_FRAME_SIZE).peekable();
    while let Some(chunk) = chunks.next() {
        let flags = if chunks.peek().is_none() { H2_FLAG_END_STREAM } else { 0 };
        h2_write_frame(w, H2_FRAME_DATA, flags, stream_id, chunk)?;
    }
    Ok(())
}

fn h2_unary_exchange<S: Read + Write>(
    stream: &mut S,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<GrpcCallResult> {
    let unlimited_response = NetworkLimits::current().unlimited_response;
    stream.write_all(H2_CLIENT_PREFACE).context("Failed to send HTTP/2 preface")?;
    h2_write_frame(stream, H2_FRAME_SETTINGS, 0, 0, &[])
        .context("Failed to send HTTP/2 SETTINGS")?;

    let mut hblock = Vec::with_capacity(256);
    hpack_encode_indexed(&mut hblock, 3); // :method = POST
    if scheme == "https" {
        hpack_encode_indexed(&mut hblock, 7); // :scheme = https
    } else {
        hpack_encode_indexed(&mut hblock, 6); // :scheme = http
    }
    hpack_encode_literal(&mut hblock, ":authority", authority);
    hpack_encode_literal(&mut hblock, ":path", path);
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if lk == "host" || lk == "connection" {
            continue;
        }
        hpack_encode_literal(&mut hblock, &lk, v);
    }

    h2_write_header_block(stream, 1, &hblock).context("Failed to send gRPC request headers")?;
    h2_write_data_frames(stream, 1, body).context("Failed to send gRPC request body")?;
    stream.flush().context("Failed to flush gRPC request")?;

    let mut decoder = HpackDecoder::new();
    let mut merged_headers = HeaderMap::new();
    let mut body_bytes: Vec<u8> = Vec::new();
    let mut status_code: u16 = 0;
    let mut pending_header_block: Option<(Vec<u8>, bool)> = None;
    let mut stream_ended = false;

    for _ in 0..256 {
        let (ftype, flags, sid, payload) = h2_read_frame(stream, unlimited_response)?;
        if pending_header_block.is_some() && !(ftype == H2_FRAME_CONTINUATION && sid == 1) {
            bail!("HTTP/2 protocol error: unexpected frame while awaiting CONTINUATION");
        }
        match ftype {
            H2_FRAME_SETTINGS => {
                if (flags & H2_FLAG_ACK) == 0 {
                    h2_write_frame(stream, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[])?;
                    stream.flush()?;
                }
            }
            H2_FRAME_PING => {
                if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 {
                    h2_write_frame(stream, H2_FRAME_PING, H2_FLAG_ACK, 0, &payload)?;
                    stream.flush()?;
                }
            }
            H2_FRAME_WINDOW_UPDATE => {}
            H2_FRAME_GOAWAY => {
                let (last_stream_id, err_code) = if payload.len() >= 8 {
                    let last =
                        u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                    let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    (last, code)
                } else {
                    (0, 1)
                };
                if last_stream_id < 1 || err_code != 0 {
                    bail!(
                        "HTTP/2 server sent GOAWAY (last_stream_id={last_stream_id}, error={err_code})"
                    );
                }
            }
            H2_FRAME_RST_STREAM if sid == 1 => {
                let err_code = if payload.len() >= 4 {
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                } else {
                    0
                };
                bail!("HTTP/2 stream reset by server (code={err_code})");
            }
            H2_FRAME_HEADERS if sid == 1 => {
                let mut slice = payload.as_slice();
                let pad_len = if (flags & H2_FLAG_PADDED) != 0 {
                    let p =
                        *slice.first().ok_or_else(|| anyhow!("truncated padded HEADERS"))? as usize;
                    slice = &slice[1..];
                    p
                } else {
                    0
                };
                if (flags & H2_FLAG_PRIORITY) != 0 {
                    if slice.len() < 5 {
                        bail!("truncated priority HEADERS");
                    }
                    slice = &slice[5..];
                }
                if pad_len > slice.len() {
                    bail!("invalid HTTP/2 HEADERS padding");
                }
                slice = &slice[..slice.len() - pad_len];
                if slice.len() > MAX_HPACK_HEADER_BLOCK_BYTES {
                    bail!("HTTP/2 header block exceeded size limit");
                }
                let end_stream = (flags & H2_FLAG_END_STREAM) != 0;
                if (flags & H2_FLAG_END_HEADERS) != 0 {
                    for (k, v) in decoder.decode(slice)? {
                        if k == ":status" {
                            status_code = v.parse::<u16>().unwrap_or(status_code);
                        } else if let (Ok(name), Ok(val)) =
                            (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v))
                        {
                            merged_headers.append(name, val);
                        }
                    }
                    if end_stream {
                        stream_ended = true;
                        break;
                    }
                } else {
                    pending_header_block = Some((slice.to_vec(), end_stream));
                }
            }
            H2_FRAME_CONTINUATION if sid == 1 => {
                let Some((mut buf, end_stream)) = pending_header_block.take() else {
                    bail!("unexpected HTTP/2 CONTINUATION frame");
                };
                if buf.len().saturating_add(payload.len()) > MAX_HPACK_HEADER_BLOCK_BYTES {
                    bail!("HTTP/2 header block exceeded size limit");
                }
                buf.extend_from_slice(&payload);
                if (flags & H2_FLAG_END_HEADERS) != 0 {
                    for (k, v) in decoder.decode(&buf)? {
                        if k == ":status" {
                            status_code = v.parse::<u16>().unwrap_or(status_code);
                        } else if let (Ok(name), Ok(val)) =
                            (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v))
                        {
                            merged_headers.append(name, val);
                        }
                    }
                    if end_stream {
                        stream_ended = true;
                        break;
                    }
                } else {
                    pending_header_block = Some((buf, end_stream));
                }
            }
            H2_FRAME_DATA if sid == 1 => {
                let mut slice = payload.as_slice();
                let pad_len = if (flags & H2_FLAG_PADDED) != 0 {
                    let p =
                        *slice.first().ok_or_else(|| anyhow!("truncated padded DATA"))? as usize;
                    slice = &slice[1..];
                    p
                } else {
                    0
                };
                if pad_len > slice.len() {
                    bail!("invalid HTTP/2 DATA padding");
                }
                slice = &slice[..slice.len() - pad_len];
                if !unlimited_response
                    && body_bytes.len().saturating_add(slice.len()) > MAX_GRPC_RESPONSE_BYTES
                {
                    bail!("gRPC validation response exceeded size limit");
                }
                body_bytes.extend_from_slice(slice);
                if !payload.is_empty() {
                    let inc = (payload.len() as u32).to_be_bytes();
                    let _ = h2_write_frame(stream, H2_FRAME_WINDOW_UPDATE, 0, 0, &inc);
                    let _ = h2_write_frame(stream, H2_FRAME_WINDOW_UPDATE, 0, 1, &inc);
                    let _ = stream.flush();
                }
                if (flags & H2_FLAG_END_STREAM) != 0 {
                    stream_ended = true;
                    break;
                }
            }
            _ => {}
        }
    }

    if !stream_ended {
        bail!("HTTP/2 response did not complete with END_STREAM");
    }
    let http_status = StatusCode::from_u16(status_code).map_err(|_| {
        anyhow!("HTTP/2 response missing or invalid :status header ({status_code})")
    })?;
    Ok(GrpcCallResult { http_status, headers: merged_headers, body_bytes })
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        let mut rem = value - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn hpack_encode_indexed(out: &mut Vec<u8>, index: usize) {
    hpack_encode_int(out, 7, 0x80, index);
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // Literal Header Field without Indexing — New Name (RFC 7541 §6.2.2)
    out.push(0x00);
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

const HPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

struct HpackDecoder {
    dynamic: Vec<(String, String)>,
    dynamic_size: usize,
    max_size: usize,
}

impl HpackDecoder {
    fn new() -> Self {
        Self { dynamic: Vec::new(), dynamic_size: 0, max_size: 4096 }
    }

    fn lookup(&self, idx: usize) -> Result<(String, String)> {
        if idx == 0 {
            bail!("invalid HPACK index 0");
        }
        if idx <= HPACK_STATIC_TABLE.len() {
            let (k, v) = HPACK_STATIC_TABLE[idx - 1];
            return Ok((k.to_string(), v.to_string()));
        }
        let dyn_idx = idx - HPACK_STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .cloned()
            .ok_or_else(|| anyhow!("HPACK dynamic index {idx} out of range"))
    }

    fn insert(&mut self, name: String, value: String) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_size {
            self.dynamic.clear();
            self.dynamic_size = 0;
            return;
        }
        while self.dynamic_size + entry_size > self.max_size {
            if let Some((k, v)) = self.dynamic.pop() {
                self.dynamic_size = self.dynamic_size.saturating_sub(k.len() + v.len() + 32);
            } else {
                break;
            }
        }
        self.dynamic.insert(0, (name, value));
        self.dynamic_size += entry_size;
    }

    fn update_max_size(&mut self, new_max: usize) -> Result<()> {
        if new_max > MAX_HPACK_TABLE_SIZE {
            bail!(
                "HPACK dynamic table size update ({new_max}) exceeds negotiated maximum ({MAX_HPACK_TABLE_SIZE})"
            );
        }
        self.max_size = new_max;
        while self.dynamic_size > self.max_size {
            if let Some((k, v)) = self.dynamic.pop() {
                self.dynamic_size = self.dynamic_size.saturating_sub(k.len() + v.len() + 32);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>> {
        if block.len() > MAX_HPACK_HEADER_BLOCK_BYTES {
            bail!("HPACK header block exceeded size limit");
        }
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut seen_header_field = false;
        let mut decoded_bytes = 0usize;
        while pos < block.len() {
            let b = block[pos];
            let pair = if (b & 0x80) != 0 {
                let idx = hpack_decode_int(block, &mut pos, 7)?;
                Some(self.lookup(idx)?)
            } else if (b & 0x40) != 0 {
                let idx = hpack_decode_int(block, &mut pos, 6)?;
                let name = if idx == 0 {
                    hpack_decode_string(block, &mut pos)?
                } else {
                    self.lookup(idx)?.0
                };
                let value = hpack_decode_string(block, &mut pos)?;
                self.insert(name.clone(), value.clone());
                Some((name, value))
            } else if (b & 0x20) != 0 {
                if seen_header_field {
                    bail!("HPACK dynamic table size update must appear at start of header block");
                }
                let new_max = hpack_decode_int(block, &mut pos, 5)?;
                self.update_max_size(new_max)?;
                None
            } else {
                let idx = hpack_decode_int(block, &mut pos, 4)?;
                let name = if idx == 0 {
                    hpack_decode_string(block, &mut pos)?
                } else {
                    self.lookup(idx)?.0
                };
                let value = hpack_decode_string(block, &mut pos)?;
                Some((name, value))
            };
            if let Some((name, value)) = pair {
                seen_header_field = true;
                if out.len() >= MAX_HPACK_HEADERS {
                    bail!("HPACK decoded header count exceeded limit");
                }
                decoded_bytes = decoded_bytes.saturating_add(name.len() + value.len());
                if decoded_bytes > MAX_HPACK_DECODED_BYTES {
                    bail!("HPACK decoded header bytes exceeded limit");
                }
                out.push((name, value));
            }
        }
        Ok(out)
    }
}

fn hpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize> {
    if *pos >= data.len() {
        bail!("truncated HPACK integer");
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (data[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() {
            bail!("truncated HPACK multibyte integer");
        }
        let b = data[*pos];
        *pos += 1;
        if shift >= 28 {
            bail!("HPACK integer overflow");
        }
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn hpack_decode_string(data: &[u8], pos: &mut usize) -> Result<String> {
    if *pos >= data.len() {
        bail!("truncated HPACK string");
    }
    let huffman = (data[*pos] & 0x80) != 0;
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        bail!("truncated HPACK string payload");
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    let bytes = if huffman { hpack_huffman_decode(slice)? } else { slice.to_vec() };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// RFC 7541 Appendix B HPACK Huffman code table `(code, bit_length)` for symbols 0..=255.
const HPACK_HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

fn hpack_huffman_decode(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    for &byte in input {
        acc = (acc << 8) | (byte as u64);
        bits += 8;
        while bits >= 5 {
            let mut matched = None;
            for (sym, &(code, len)) in HPACK_HUFFMAN.iter().enumerate() {
                if len <= bits {
                    let top = (acc >> (bits - len)) as u32;
                    let mask = if len == 32 { u32::MAX } else { (1u32 << len) - 1 };
                    if (top & mask) == code {
                        matched = Some((sym as u8, len));
                        break;
                    }
                }
            }
            if let Some((sym, len)) = matched {
                out.push(sym);
                bits -= len;
                if bits == 0 {
                    acc = 0;
                } else {
                    acc &= (1u64 << bits) - 1;
                }
            } else {
                break;
            }
        }
        if bits >= 30 {
            bail!("invalid HPACK Huffman code");
        }
    }
    if bits > 7 {
        bail!("invalid HPACK Huffman encoding (trailing bits)");
    }
    if bits > 0 {
        let expected_pad = (1u64 << bits) - 1;
        if (acc & expected_pad) != expected_pad {
            bail!("invalid HPACK Huffman padding");
        }
    }
    Ok(out)
}

/// Helper to render & execute a gRPC request from rule templates.
pub async fn grpc_unary_call_from_rule(
    url: &Url,
    header_templates: &BTreeMap<String, String>,
    body_template: &Option<String>,
    parser: &liquid::Parser,
    globals: &Object,
    timeout: Duration,
) -> Result<GrpcCallResult> {
    let (headers, body) = render_request(
        header_templates,
        body_template,
        parser,
        globals,
        &mut TemplateWorkBudget::default(),
    )?;
    grpc_unary_call(url, headers, body, timeout).await
}

/// Synchronous counterpart to [`grpc_unary_call_from_rule`].
#[doc(hidden)]
pub fn grpc_unary_call_from_rule_sync(
    url: &Url,
    header_templates: &BTreeMap<String, String>,
    body_template: &Option<String>,
    parser: &liquid::Parser,
    globals: &Object,
    timeout: Duration,
) -> Result<GrpcCallResult> {
    let (headers, body) = render_request(
        header_templates,
        body_template,
        parser,
        globals,
        &mut TemplateWorkBudget::default(),
    )?;
    grpc_unary_call_sync(url, headers, body, timeout)
}

pub(crate) fn render_request(
    header_templates: &BTreeMap<String, String>,
    body_template: &Option<String>,
    parser: &liquid::Parser,
    globals: &Object,
    budget: &mut TemplateWorkBudget,
) -> Result<(HeaderMap, Vec<u8>)> {
    let headers = header_map_from_templates(header_templates, parser, globals, budget)?;
    let body = match body_template {
        Some(t) => {
            let tmpl =
                parser.parse(t).map_err(|_| anyhow!("Failed to parse gRPC body template"))?;
            let rendered = budget
                .render(&tmpl, globals)
                .map_err(|_| anyhow!("Failed to render gRPC body template"))?;
            rendered.into_bytes()
        }
        None => Vec::new(),
    };

    Ok((headers, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpack_huffman_decodes_rfc7541_vectors() {
        let raw = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        assert_eq!(hpack_huffman_decode(&raw).unwrap(), b"www.example.com");
        let raw2 = [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        assert_eq!(hpack_huffman_decode(&raw2).unwrap(), b"no-cache");
    }

    #[test]
    fn hpack_decoder_enforces_table_size_and_ordering_limits() {
        let mut decoder = HpackDecoder::new();
        // Dynamic table size update to 8192 (> 4096 negotiated max): prefix 0x20 | 31, then 8161.
        let mut oversize = vec![0x3f];
        let mut rem = 8192 - 31;
        while rem >= 128 {
            oversize.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        oversize.push(rem as u8);
        assert!(decoder.decode(&oversize).is_err());

        // Dynamic table size update after an indexed header field (:status 200 = 0x88) must fail.
        let mut after_header = vec![0x88, 0x20];
        assert!(decoder.decode(&after_header).is_err());

        // Valid size update at start followed by :status 200 succeeds.
        after_header.swap(0, 1);
        let decoded = decoder.decode(&after_header).unwrap();
        assert_eq!(decoded, vec![(":status".to_string(), "200".to_string())]);
    }

    #[test]
    fn h2_write_header_and_data_chunks_exceeding_default_max_frame_size() {
        let mut wire = Vec::new();
        let big = vec![b'x'; H2_DEFAULT_MAX_FRAME_SIZE + 17];
        h2_write_header_block(&mut wire, 1, &big).unwrap();
        h2_write_data_frames(&mut wire, 1, &big).unwrap();

        let mut cursor = std::io::Cursor::new(wire);
        let (t1, f1, s1, p1) = h2_read_frame(&mut cursor, true).unwrap();
        assert_eq!((t1, f1, s1, p1.len()), (H2_FRAME_HEADERS, 0, 1, H2_DEFAULT_MAX_FRAME_SIZE));
        let (t2, f2, s2, p2) = h2_read_frame(&mut cursor, true).unwrap();
        assert_eq!((t2, f2, s2, p2.len()), (H2_FRAME_CONTINUATION, H2_FLAG_END_HEADERS, 1, 17));
        let (t3, f3, s3, p3) = h2_read_frame(&mut cursor, true).unwrap();
        assert_eq!((t3, f3, s3, p3.len()), (H2_FRAME_DATA, 0, 1, H2_DEFAULT_MAX_FRAME_SIZE));
        let (t4, f4, s4, p4) = h2_read_frame(&mut cursor, true).unwrap();
        assert_eq!((t4, f4, s4, p4.len()), (H2_FRAME_DATA, H2_FLAG_END_STREAM, 1, 17));
    }

    #[tokio::test]
    async fn crypto_grpc_templates_do_not_expose_liquid_inputs() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let globals = liquid::object!({"TOKEN": "SENSITIVE-KEY-MATERIAL"});
        let url = Url::parse("https://crypto.example.invalid").unwrap();
        for source in [
            "{{ TOKEN | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | unknown_crypto_filter }}",
        ] {
            let templates = BTreeMap::from([("authorization".into(), source.into())]);
            let error = header_map_from_templates(
                &templates,
                &parser,
                &globals,
                &mut TemplateWorkBudget::default(),
            )
            .unwrap_err();
            assert!(!format!("{error:#}").contains("SENSITIVE-KEY-MATERIAL"));
            let error = grpc_unary_call_from_rule(
                &url,
                &BTreeMap::new(),
                &Some(source.into()),
                &parser,
                &globals,
                Duration::from_secs(1),
            )
            .await
            .err()
            .expect("invalid template must fail before transport");
            assert!(!format!("{error:#}").contains("SENSITIVE-KEY-MATERIAL"));
        }
    }
}
