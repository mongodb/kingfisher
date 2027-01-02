//! Native Git smart-protocol wire client (v0/v1 and v2 over smart HTTP, SSH, or git://).
//!
//! Handles pkt-line framing, ref discovery, `ls-refs`, want/have negotiation,
//! side-band demultiplexing, verified `gix-pack` bundle installation, shallow
//! boundary updates, tag auto-follow, and packed/loose reference transactions.
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, BufReader, Read, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail, ensure};
use gix::{
    ObjectId,
    bstr::{BStr, BString, ByteSlice},
    objs::Kind,
    refs::{
        Target,
        transaction::{PreviousValue, RefEdit},
    },
    refspec::{MatchGroup, RefSpec, match_group::SourceRef},
    remote::{Direction, fetch::Tags},
};

use super::{RemoteHead, http, local};

const MAX_PKT_LINE_LEN: usize = 65_520;
const MAX_HAVES: usize = 256;
const AGENT: &str = "kingfisher";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Protocol {
    V0 = 0,
    V1 = 1,
    V2 = 2,
}

impl Protocol {
    pub(super) fn from_config(repo: &gix::Repository) -> Result<Self> {
        match repo.config_snapshot().integer("protocol.version") {
            None | Some(2) => Ok(Self::V2),
            Some(1) => Ok(Self::V1),
            Some(0) => Ok(Self::V0),
            Some(other) => bail!("Unsupported Git protocol.version: {other}"),
        }
    }
}

pub(super) enum Transport<'a> {
    Http(&'a mut http::Http),
    Stream { reader: &'a mut dyn BufRead, writer: &'a mut dyn Write },
}

#[derive(Debug, Default, Clone)]
pub(super) struct Capabilities {
    pub(super) side_band_64k: bool,
    pub(super) side_band: bool,
    pub(super) ofs_delta: bool,
    pub(super) include_tag: bool,
    pub(super) shallow: bool,
    pub(super) no_progress: bool,
    pub(super) thin_pack: bool,
    pub(super) ls_refs_unborn: bool,
    pub(super) object_format: Option<gix::hash::Kind>,
}

#[derive(Debug, Clone)]
pub(super) enum RemoteRefTarget {
    Direct(ObjectId),
    Symbolic { target: BString, id: ObjectId },
    Unborn { target: BString },
}

#[derive(Debug, Clone)]
pub(super) struct RemoteRef {
    pub(super) name: BString,
    pub(super) target: RemoteRefTarget,
    pub(super) peeled: Option<ObjectId>,
}

impl RemoteRef {
    pub(super) fn id(&self) -> Option<ObjectId> {
        match &self.target {
            RemoteRefTarget::Direct(id) | RemoteRefTarget::Symbolic { id, .. } => Some(*id),
            RemoteRefTarget::Unborn { .. } => None,
        }
    }

    fn item(&self) -> gix::refspec::match_group::Item<'_> {
        let target = match &self.target {
            RemoteRefTarget::Direct(id) | RemoteRefTarget::Symbolic { id, .. } => Some(id.as_ref()),
            RemoteRefTarget::Unborn { .. } => None,
        };
        gix::refspec::match_group::Item {
            full_ref_name: self.name.as_bstr(),
            target,
            object: self.peeled.as_deref(),
        }
    }
}

pub(super) struct Handshake {
    pub(super) version: Protocol,
    pub(super) capabilities: Capabilities,
    pub(super) refs: Vec<RemoteRef>,
    pub(super) hash_kind: gix::hash::Kind,
}

impl Handshake {
    pub(super) fn head(&self) -> RemoteHead {
        for reference in &self.refs {
            if reference.name != b"HEAD".as_bstr() {
                continue;
            }
            return match &reference.target {
                RemoteRefTarget::Symbolic { target, id } => {
                    RemoteHead { target: Some(target.clone()), id: Some(*id) }
                }
                RemoteRefTarget::Unborn { target } => {
                    RemoteHead { target: Some(target.clone()), id: None }
                }
                RemoteRefTarget::Direct(id) => RemoteHead { target: None, id: Some(*id) },
            };
        }
        RemoteHead::default()
    }

    pub(super) fn has_ref(&self, name: &BStr) -> bool {
        self.refs.iter().any(|reference| reference.name.as_bstr() == name)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PktLine {
    Data(Vec<u8>),
    Flush,
    Delim,
    ResponseEnd,
    Eof,
}

fn read_pkt_line(reader: &mut dyn Read) -> Result<PktLine> {
    let mut header = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader.read(&mut header[filled..]).context("Failed to read Git pkt-line header")?;
        if n == 0 {
            if filled == 0 {
                return Ok(PktLine::Eof);
            }
            bail!("Truncated Git pkt-line header");
        }
        filled += n;
    }
    let hex = std::str::from_utf8(&header).context("Invalid non-UTF-8 Git pkt-line length")?;
    let length = usize::from_str_radix(hex, 16)
        .with_context(|| format!("Invalid Git pkt-line length '{hex}'"))?;
    match length {
        0 => Ok(PktLine::Flush),
        1 => Ok(PktLine::Delim),
        2 => Ok(PktLine::ResponseEnd),
        3 => bail!("Invalid Git pkt-line length 0003"),
        len if len > MAX_PKT_LINE_LEN => bail!("Git pkt-line exceeds maximum size ({len} bytes)"),
        len => {
            let mut data = vec![0u8; len - 4];
            reader.read_exact(&mut data).context("Truncated Git pkt-line payload")?;
            Ok(PktLine::Data(data))
        }
    }
}

fn write_pkt_line(out: &mut Vec<u8>, payload: &[u8]) {
    let len = payload.len() + 4;
    out.extend_from_slice(format!("{len:04x}").as_bytes());
    out.extend_from_slice(payload);
}

fn write_flush(out: &mut Vec<u8>) {
    out.extend_from_slice(b"0000");
}

fn write_delim(out: &mut Vec<u8>) {
    out.extend_from_slice(b"0001");
}

fn check_interrupt(interrupt: &AtomicBool) -> Result<()> {
    ensure!(!interrupt.load(Ordering::Relaxed), "Git fetch interrupted");
    Ok(())
}

fn parse_hash_kind(value: &str) -> Result<gix::hash::Kind> {
    match value {
        "sha1" => Ok(gix::hash::Kind::Sha1),
        other => bail!("Unsupported Git object-format '{other}'"),
    }
}

fn parse_object_id(hex: &[u8]) -> Result<ObjectId> {
    ObjectId::from_hex(hex).with_context(|| format!("Invalid Git object ID '{}'", hex.as_bstr()))
}

fn parse_v1_capabilities(raw: &[u8]) -> Result<(Capabilities, HashMap<BString, BString>)> {
    let mut caps = Capabilities::default();
    let mut symrefs = HashMap::new();
    let text = std::str::from_utf8(raw).context("Invalid UTF-8 in Git capabilities")?;
    for token in text.split_ascii_whitespace() {
        if let Some(value) = token.strip_prefix("symref=") {
            if let Some((from, to)) = value.split_once(':') {
                symrefs.insert(BString::from(from), BString::from(to));
            }
        } else if let Some(value) = token.strip_prefix("object-format=") {
            caps.object_format = Some(parse_hash_kind(value)?);
        } else {
            match token {
                "side-band-64k" => caps.side_band_64k = true,
                "side-band" => caps.side_band = true,
                "ofs-delta" => caps.ofs_delta = true,
                "include-tag" => caps.include_tag = true,
                "shallow" => caps.shallow = true,
                "no-progress" => caps.no_progress = true,
                "thin-pack" => caps.thin_pack = true,
                _ => {}
            }
        }
    }
    Ok((caps, symrefs))
}

fn parse_v1_refs(first_line: Vec<u8>, reader: &mut dyn Read) -> Result<Handshake> {
    let mut refs: Vec<RemoteRef> = Vec::new();
    let mut caps = Capabilities::default();
    let mut symrefs = HashMap::<BString, BString>::new();
    let mut inferred_hash: Option<gix::hash::Kind> = None;

    let mut process_line = |line: &[u8], is_first: bool| -> Result<()> {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if line.is_empty() {
            return Ok(());
        }
        let main = if is_first {
            if let Some(nul) = line.iter().position(|&b| b == 0) {
                let (parsed_caps, parsed_symrefs) = parse_v1_capabilities(&line[nul + 1..])?;
                caps = parsed_caps;
                symrefs = parsed_symrefs;
                &line[..nul]
            } else {
                line
            }
        } else {
            line
        };
        let Some(space) = main.iter().position(|&b| b == b' ') else {
            bail!("Malformed Git ref advertisement line '{}'", main.as_bstr());
        };
        let oid = parse_object_id(&main[..space])?;
        inferred_hash.get_or_insert(oid.kind());
        let name = &main[space + 1..];
        if name == b"capabilities^{}" && oid.is_null() {
            return Ok(());
        }
        if let Some(base_name) = name.strip_suffix(b"^{}") {
            if let Some(last) = refs.last_mut().filter(|r| r.name.as_slice() == base_name) {
                last.peeled = Some(oid);
            }
            return Ok(());
        }
        let name_bstring = BString::from(name);
        let target = match symrefs.get(&name_bstring) {
            Some(symref) => RemoteRefTarget::Symbolic { target: symref.clone(), id: oid },
            None => RemoteRefTarget::Direct(oid),
        };
        refs.push(RemoteRef { name: name_bstring, target, peeled: None });
        Ok(())
    };

    process_line(&first_line, true)?;
    loop {
        match read_pkt_line(reader)? {
            PktLine::Data(line) => process_line(&line, false)?,
            PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => break,
            PktLine::Delim => {}
        }
    }

    let hash_kind = caps.object_format.or(inferred_hash).unwrap_or(gix::hash::Kind::Sha1);
    Ok(Handshake { version: Protocol::V1, capabilities: caps, refs, hash_kind })
}

fn parse_v2_capabilities(reader: &mut dyn Read) -> Result<Capabilities> {
    let mut caps = Capabilities {
        side_band_64k: true,
        ofs_delta: true,
        no_progress: true,
        thin_pack: true,
        ..Capabilities::default()
    };
    loop {
        match read_pkt_line(reader)? {
            PktLine::Data(line) => {
                let line = line.strip_suffix(b"\n").unwrap_or(&line);
                let Ok(text) = std::str::from_utf8(line) else { continue };
                if let Some(value) = text.strip_prefix("object-format=") {
                    caps.object_format = Some(parse_hash_kind(value)?);
                } else if let Some(args) = text.strip_prefix("ls-refs=") {
                    if args.split_ascii_whitespace().any(|tok| tok == "unborn") {
                        caps.ls_refs_unborn = true;
                    }
                } else if let Some(args) = text.strip_prefix("fetch=") {
                    for tok in args.split_ascii_whitespace() {
                        match tok {
                            "shallow" => caps.shallow = true,
                            "include-tag" => caps.include_tag = true,
                            _ => {}
                        }
                    }
                } else if text == "fetch" {
                    // Bare `fetch` capability still allows standard v2 fetch options.
                    caps.include_tag = true;
                }
            }
            PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => break,
            PktLine::Delim => {}
        }
    }
    Ok(caps)
}

fn build_v2_ls_refs_request(caps: &Capabilities) -> Vec<u8> {
    let mut body = Vec::new();
    write_pkt_line(&mut body, b"command=ls-refs\n");
    write_pkt_line(&mut body, format!("agent={AGENT}\n").as_bytes());
    if let Some(kind) = caps.object_format
        && kind != gix::hash::Kind::Sha1
    {
        write_pkt_line(&mut body, format!("object-format={kind}\n").as_bytes());
    }
    write_delim(&mut body);
    write_pkt_line(&mut body, b"peel\n");
    write_pkt_line(&mut body, b"symrefs\n");
    if caps.ls_refs_unborn {
        write_pkt_line(&mut body, b"unborn\n");
    }
    write_flush(&mut body);
    body
}

fn parse_v2_ls_refs(reader: &mut dyn Read, caps: Capabilities) -> Result<Handshake> {
    let mut refs = Vec::new();
    let mut inferred_hash = None;
    loop {
        match read_pkt_line(reader)? {
            PktLine::Data(line) => {
                let line = line.strip_suffix(b"\n").unwrap_or(&line);
                if line.is_empty() {
                    continue;
                }
                let mut parts = line.split(|&b| b == b' ');
                let Some(first) = parts.next() else { continue };
                let Some(name_bytes) = parts.next() else {
                    bail!("Malformed Git v2 ls-refs line '{}'", line.as_bstr());
                };
                let mut symref_target: Option<BString> = None;
                let mut peeled: Option<ObjectId> = None;
                for attr in parts {
                    if let Some(val) = attr.strip_prefix(b"symref-target:") {
                        symref_target = Some(BString::from(val));
                    } else if let Some(val) = attr.strip_prefix(b"peeled:") {
                        peeled = Some(parse_object_id(val)?);
                    }
                }
                let name = BString::from(name_bytes);
                let target = if first == b"unborn" {
                    let Some(symref) = symref_target else { continue };
                    RemoteRefTarget::Unborn { target: symref }
                } else {
                    let oid = parse_object_id(first)?;
                    inferred_hash.get_or_insert(oid.kind());
                    match symref_target {
                        Some(symref) => RemoteRefTarget::Symbolic { target: symref, id: oid },
                        None => RemoteRefTarget::Direct(oid),
                    }
                };
                refs.push(RemoteRef { name, target, peeled });
            }
            PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => break,
            PktLine::Delim => {}
        }
    }
    let hash_kind = caps.object_format.or(inferred_hash).unwrap_or(gix::hash::Kind::Sha1);
    Ok(Handshake { version: Protocol::V2, capabilities: caps, refs, hash_kind })
}

pub(super) fn handshake(
    transport: &mut Transport<'_>,
    requested: Protocol,
    interrupt: &AtomicBool,
) -> Result<Handshake> {
    check_interrupt(interrupt)?;
    match transport {
        Transport::Http(client) => {
            let mut reader = client.get_info_refs(requested)?;
            let first = match read_pkt_line(&mut reader)? {
                PktLine::Data(line) if line.starts_with(b"# service=") => {
                    // Smart-HTTP service header is followed by a flush packet before protocol data.
                    match read_pkt_line(&mut reader)? {
                        PktLine::Flush => read_pkt_line(&mut reader)?,
                        other => other,
                    }
                }
                other => other,
            };
            match first {
                PktLine::Data(line)
                    if line.strip_suffix(b"\n").unwrap_or(&line) == b"version 2" =>
                {
                    let caps = parse_v2_capabilities(&mut reader)?;
                    drop(reader);
                    check_interrupt(interrupt)?;
                    let request = build_v2_ls_refs_request(&caps);
                    let mut ls_reader = client.post_upload_pack(Protocol::V2, request)?;
                    parse_v2_ls_refs(&mut ls_reader, caps)
                }
                PktLine::Data(line) => parse_v1_refs(line, &mut reader),
                PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => Ok(Handshake {
                    version: Protocol::V1,
                    capabilities: Capabilities::default(),
                    refs: Vec::new(),
                    hash_kind: gix::hash::Kind::Sha1,
                }),
                PktLine::Delim => bail!("Unexpected Git pkt-line delimiter during ref discovery"),
            }
        }
        Transport::Stream { reader, writer, .. } => match read_pkt_line(*reader)? {
            PktLine::Data(line) if line.strip_suffix(b"\n").unwrap_or(&line) == b"version 2" => {
                let caps = parse_v2_capabilities(*reader)?;
                check_interrupt(interrupt)?;
                let request = build_v2_ls_refs_request(&caps);
                writer.write_all(&request).context("Failed to send Git v2 ls-refs request")?;
                writer.flush().context("Failed to flush Git v2 ls-refs request")?;
                parse_v2_ls_refs(*reader, caps)
            }
            PktLine::Data(line) => parse_v1_refs(line, *reader),
            PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => Ok(Handshake {
                version: Protocol::V1,
                capabilities: Capabilities::default(),
                refs: Vec::new(),
                hash_kind: gix::hash::Kind::Sha1,
            }),
            PktLine::Delim => bail!("Unexpected Git pkt-line delimiter during ref discovery"),
        },
    }
}

/// Gracefully terminate a stateful stream (SSH / git://) when no pack fetch will follow.
pub(super) fn close_without_fetch(transport: &mut Transport<'_>) {
    if let Transport::Stream { writer, .. } = transport {
        let _ = writer.write_all(b"0000");
        let _ = writer.flush();
    }
}

/// Demultiplex Git sideband packets (channel 1 = pack data, channel 2 = progress, channel 3 = error).
struct SidebandReader<'a> {
    inner: &'a mut dyn Read,
    buffer: Vec<u8>,
    offset: usize,
    done: bool,
    interrupt: &'a AtomicBool,
}

impl<'a> SidebandReader<'a> {
    fn new(inner: &'a mut dyn Read, interrupt: &'a AtomicBool) -> Self {
        Self { inner, buffer: Vec::new(), offset: 0, done: false, interrupt }
    }
}

impl Read for SidebandReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.offset < self.buffer.len() {
                let n = out.len().min(self.buffer.len() - self.offset);
                out[..n].copy_from_slice(&self.buffer[self.offset..self.offset + n]);
                self.offset += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            if self.interrupt.load(Ordering::Relaxed) {
                return Err(io::Error::other("Git fetch interrupted"));
            }
            match read_pkt_line(self.inner).map_err(io::Error::other)? {
                PktLine::Data(packet) => {
                    if packet.is_empty() {
                        continue;
                    }
                    match packet[0] {
                        1 => {
                            self.buffer = packet;
                            self.offset = 1;
                        }
                        2 => {
                            // Remote progress text; suppress to keep scanner output clean.
                            continue;
                        }
                        3 => {
                            let message = String::from_utf8_lossy(&packet[1..]).trim().to_owned();
                            return Err(io::Error::other(format!("Remote Git error: {message}")));
                        }
                        other => {
                            return Err(io::Error::other(format!(
                                "Unexpected Git sideband channel {other}"
                            )));
                        }
                    }
                }
                PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => {
                    self.done = true;
                    return Ok(0);
                }
                PktLine::Delim => continue,
            }
        }
    }
}

/// Reader that replays an already-read prefix (e.g., first pkt-line) before streaming `inner`.
struct PrefixedReader<'a> {
    prefix: Vec<u8>,
    offset: usize,
    inner: &'a mut dyn Read,
}

impl Read for PrefixedReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let n = out.len().min(self.prefix.len() - self.offset);
            out[..n].copy_from_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            return Ok(n);
        }
        self.inner.read(out)
    }
}

fn collect_haves(repo: &gix::Repository) -> Result<Vec<ObjectId>> {
    let mut seen = HashSet::new();
    let mut haves = Vec::new();
    for reference in repo.references()?.all()? {
        let Ok(reference) = reference else { continue };
        let Some(id) = reference.target().try_id().map(ToOwned::to_owned) else { continue };
        if seen.insert(id) {
            haves.push(id);
            if haves.len() >= MAX_HAVES {
                break;
            }
        }
    }
    Ok(haves)
}

fn build_v1_fetch_request(
    caps: &Capabilities,
    wants: &[ObjectId],
    haves: &[ObjectId],
    shallow: &HashSet<ObjectId>,
    fetch_tags: Tags,
) -> (Vec<u8>, bool) {
    // Stateless HTTP v1 sends want/have/done in a single request, so do not advertise
    // multi_ack / multi_ack_detailed (which cause intermediate `ACK <oid> continue/common/ready`
    // lines before the final ACK/NAK and pack stream).
    let mut cap_tokens = Vec::new();
    let use_sideband = if caps.side_band_64k {
        cap_tokens.push("side-band-64k");
        true
    } else if caps.side_band {
        cap_tokens.push("side-band");
        true
    } else {
        false
    };
    if caps.ofs_delta {
        cap_tokens.push("ofs-delta");
    }
    if caps.no_progress {
        cap_tokens.push("no-progress");
    }
    if caps.thin_pack {
        cap_tokens.push("thin-pack");
    }
    if fetch_tags == Tags::Included && caps.include_tag {
        cap_tokens.push("include-tag");
    }
    let agent_cap = format!("agent={AGENT}");
    cap_tokens.push(&agent_cap);

    let mut body = Vec::new();
    for (idx, want) in wants.iter().enumerate() {
        let line = if idx == 0 {
            format!("want {want} {}\n", cap_tokens.join(" "))
        } else {
            format!("want {want}\n")
        };
        write_pkt_line(&mut body, line.as_bytes());
    }
    let mut shallow_ids: Vec<ObjectId> = shallow.iter().copied().collect();
    crate::util::sort_stable_by(&mut shallow_ids, |a, b| a.cmp(b));
    for id in shallow_ids {
        write_pkt_line(&mut body, format!("shallow {id}\n").as_bytes());
    }
    write_flush(&mut body);
    for have in haves {
        write_pkt_line(&mut body, format!("have {have}\n").as_bytes());
    }
    write_pkt_line(&mut body, b"done\n");
    (body, use_sideband)
}

fn build_v2_fetch_request(
    caps: &Capabilities,
    wants: &[ObjectId],
    haves: &[ObjectId],
    shallow: &HashSet<ObjectId>,
    fetch_tags: Tags,
) -> Vec<u8> {
    let mut body = Vec::new();
    write_pkt_line(&mut body, b"command=fetch\n");
    write_pkt_line(&mut body, format!("agent={AGENT}\n").as_bytes());
    if let Some(kind) = caps.object_format
        && kind != gix::hash::Kind::Sha1
    {
        write_pkt_line(&mut body, format!("object-format={kind}\n").as_bytes());
    }
    write_delim(&mut body);
    write_pkt_line(&mut body, b"thin-pack\n");
    write_pkt_line(&mut body, b"ofs-delta\n");
    write_pkt_line(&mut body, b"no-progress\n");
    if fetch_tags == Tags::Included && caps.include_tag {
        write_pkt_line(&mut body, b"include-tag\n");
    }
    let mut shallow_ids: Vec<ObjectId> = shallow.iter().copied().collect();
    crate::util::sort_stable_by(&mut shallow_ids, |a, b| a.cmp(b));
    for id in shallow_ids {
        write_pkt_line(&mut body, format!("shallow {id}\n").as_bytes());
    }
    for want in wants {
        write_pkt_line(&mut body, format!("want {want}\n").as_bytes());
    }
    for have in haves {
        write_pkt_line(&mut body, format!("have {have}\n").as_bytes());
    }
    write_pkt_line(&mut body, b"done\n");
    write_flush(&mut body);
    body
}

fn install_pack_stream(
    repo: &gix::Repository,
    pack_stream: &mut dyn Read,
    hash_kind: gix::hash::Kind,
    interrupt: &AtomicBool,
) -> Result<Option<std::path::PathBuf>> {
    let pack_dir = repo.objects.store_ref().path().join("pack");
    std::fs::create_dir_all(&pack_dir).context("Failed to create Git objects/pack directory")?;
    let mut buffered = BufReader::new(pack_stream);
    let outcome = gix_pack::Bundle::write_to_directory(
        &mut buffered,
        Some(&pack_dir),
        &mut gix::progress::Discard,
        interrupt,
        Some(&repo.objects),
        hash_kind,
        gix_pack::bundle::write::Options {
            iteration_mode: gix_pack::data::input::Mode::Verify,
            ..Default::default()
        },
    )
    .context("Failed to ingest Git packfile")?;

    let verify_result = (|| -> Result<()> {
        if let Some(bundle) = outcome.to_bundle() {
            let bundle = bundle.context("Failed to open written Git pack")?;
            bundle
                .verify_integrity(
                    &mut gix::progress::Discard,
                    interrupt,
                    gix_pack::index::verify::integrity::Options {
                        verify_mode: gix_pack::index::verify::Mode::HashCrc32Decode,
                        traversal: gix_pack::index::traverse::Algorithm::Lookup,
                        thread_limit: None,
                        make_pack_lookup_cache: gix_pack::cache::Never::default,
                    },
                )
                .context("Git packfile failed object integrity verification")?;
        }
        Ok(())
    })();
    if let Err(error) = verify_result {
        for path in
            [&outcome.data_path, &outcome.index_path, &outcome.keep_path].into_iter().flatten()
        {
            let _ = std::fs::remove_file(path);
        }
        return Err(error);
    }
    Ok(outcome.keep_path)
}

/// Returns true only for a final v1 `ACK <oid>` (no `continue`/`common`/`ready` suffix).
fn is_final_v1_ack(trimmed: &[u8]) -> bool {
    trimmed.strip_prefix(b"ACK ").is_some_and(|rest| !rest.is_empty() && !rest.contains(&b' '))
}

fn receive_v1_pack(
    repo: &gix::Repository,
    reader: &mut dyn Read,
    use_sideband: bool,
    hash_kind: gix::hash::Kind,
    shallow: &mut HashSet<ObjectId>,
    interrupt: &AtomicBool,
) -> Result<Option<std::path::PathBuf>> {
    loop {
        check_interrupt(interrupt)?;
        if !use_sideband {
            // Without sideband, peek/consume pkt-lines until NAK/ACK, then raw PACK follows.
            match read_pkt_line(reader)? {
                PktLine::Data(line) => {
                    let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                    if let Some(hex) = trimmed.strip_prefix(b"shallow ") {
                        shallow.insert(parse_object_id(hex)?);
                    } else if let Some(hex) = trimmed.strip_prefix(b"unshallow ") {
                        shallow.remove(&parse_object_id(hex)?);
                    } else if trimmed == b"NAK" || is_final_v1_ack(trimmed) {
                        return install_pack_stream(repo, reader, hash_kind, interrupt);
                    } else if trimmed.starts_with(b"PACK") {
                        let mut prefixed =
                            PrefixedReader { prefix: line, offset: 0, inner: reader };
                        return install_pack_stream(repo, &mut prefixed, hash_kind, interrupt);
                    }
                }
                PktLine::Flush => continue,
                PktLine::Eof | PktLine::ResponseEnd => return Ok(None),
                PktLine::Delim => continue,
            }
        } else {
            match read_pkt_line(reader)? {
                PktLine::Data(line) => {
                    let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                    if let Some(hex) = trimmed.strip_prefix(b"shallow ") {
                        shallow.insert(parse_object_id(hex)?);
                    } else if let Some(hex) = trimmed.strip_prefix(b"unshallow ") {
                        shallow.remove(&parse_object_id(hex)?);
                    } else if trimmed == b"NAK" || is_final_v1_ack(trimmed) {
                        let mut sideband = SidebandReader::new(reader, interrupt);
                        return install_pack_stream(repo, &mut sideband, hash_kind, interrupt);
                    } else if line.first() == Some(&3) {
                        let msg = String::from_utf8_lossy(&line[1..]).trim().to_owned();
                        bail!("Remote Git error: {msg}");
                    } else if line.first() == Some(&1) {
                        // Server started sideband immediately without NAK/ACK.
                        let mut sideband = SidebandReader {
                            inner: reader,
                            buffer: line,
                            offset: 1,
                            done: false,
                            interrupt,
                        };
                        return install_pack_stream(repo, &mut sideband, hash_kind, interrupt);
                    }
                }
                PktLine::Flush => continue,
                PktLine::Eof | PktLine::ResponseEnd => return Ok(None),
                PktLine::Delim => continue,
            }
        }
    }
}

fn receive_v2_pack(
    repo: &gix::Repository,
    reader: &mut dyn Read,
    hash_kind: gix::hash::Kind,
    shallow: &mut HashSet<ObjectId>,
    interrupt: &AtomicBool,
) -> Result<Option<std::path::PathBuf>> {
    let mut section = "";
    loop {
        check_interrupt(interrupt)?;
        match read_pkt_line(reader)? {
            PktLine::Data(line) => {
                let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                if trimmed == b"packfile" {
                    let mut sideband = SidebandReader::new(reader, interrupt);
                    return install_pack_stream(repo, &mut sideband, hash_kind, interrupt);
                } else if trimmed == b"shallow-info" {
                    section = "shallow-info";
                } else if trimmed == b"acknowledgments" || trimmed == b"wanted-refs" {
                    section = "skip";
                } else if section == "shallow-info" {
                    if let Some(hex) = trimmed.strip_prefix(b"shallow ") {
                        shallow.insert(parse_object_id(hex)?);
                    } else if let Some(hex) = trimmed.strip_prefix(b"unshallow ") {
                        shallow.remove(&parse_object_id(hex)?);
                    }
                } else if line.first() == Some(&3) {
                    let msg = String::from_utf8_lossy(&line[1..]).trim().to_owned();
                    bail!("Remote Git error: {msg}");
                }
            }
            PktLine::Delim => section = "",
            PktLine::Flush | PktLine::Eof | PktLine::ResponseEnd => return Ok(None),
        }
    }
}

fn peel_object(
    repo: &gix::Repository,
    mut id: ObjectId,
    interrupt: &AtomicBool,
) -> Result<ObjectId> {
    let mut seen = HashSet::new();
    loop {
        check_interrupt(interrupt)?;
        ensure!(seen.insert(id), "Cyclic Git tag {id}");
        let object = repo.find_object(id)?;
        if object.kind != Kind::Tag {
            return Ok(id);
        }
        id = gix::objs::TagRef::from_bytes(&object.data, id.kind())?.target();
    }
}

fn collect_reachable_objects(
    repo: &gix::Repository,
    roots: impl IntoIterator<Item = ObjectId>,
    targets: &HashSet<ObjectId>,
    shallow: &HashSet<ObjectId>,
    interrupt: &AtomicBool,
) -> Result<HashSet<ObjectId>> {
    let mut found = HashSet::new();
    let mut remaining = targets.clone();
    let mut pending: Vec<ObjectId> = roots.into_iter().collect();
    let mut visited = HashSet::new();
    while let Some(id) = pending.pop() {
        check_interrupt(interrupt)?;
        if remaining.is_empty() {
            break;
        }
        if !visited.insert(id) {
            continue;
        }
        if remaining.remove(&id) {
            found.insert(id);
            if remaining.is_empty() {
                break;
            }
        }
        let Ok(object) = repo.find_object(id) else { continue };
        match object.kind {
            Kind::Commit => {
                let commit = object.try_to_commit_ref()?;
                let tree = commit.tree();
                if remaining.contains(&tree) {
                    remaining.remove(&tree);
                    found.insert(tree);
                }
                if !shallow.contains(&id) {
                    pending.extend(commit.parents());
                }
            }
            Kind::Tag => {
                let tag = gix::objs::TagRef::from_bytes(&object.data, id.kind())?;
                pending.push(tag.target());
            }
            Kind::Tree => {
                let tree = gix::objs::TreeRef::from_bytes(&object.data, id.kind())?;
                for entry in tree.entries {
                    let oid = entry.oid.to_owned();
                    if remaining.contains(&oid) || entry.mode.is_tree() {
                        pending.push(oid);
                    }
                }
            }
            Kind::Blob => {}
        }
    }
    Ok(found)
}

fn apply_initial_packed_edits(repo: &gix::Repository, edits: Vec<RefEdit>) -> Result<()> {
    if edits.is_empty() {
        return Ok(());
    }
    let actor = gix::actor::Signature {
        name: "Kingfisher".into(),
        email: "kingfisher@localhost".into(),
        time: gix::date::Time::now_utc(),
    };
    repo.refs
        .transaction()
        .packed_refs(
            gix::refs::file::transaction::PackedRefs::DeletionsAndNonSymbolicUpdatesRemoveLooseSourceReference(
                Box::new(&repo.objects),
            ),
        )
        .prepare(
            edits,
            gix::lock::acquire::Fail::Immediately,
            gix::lock::acquire::Fail::Immediately,
        )
        .context("Failed to prepare initial Git packed-refs transaction")?
        .commit(Some(actor.to_ref(&mut gix::date::parse::TimeBuf::default())))
        .context("Failed to commit initial Git packed-refs transaction")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn fetch_from_handshake(
    repo: &gix::Repository,
    remote: &gix::Remote<'_>,
    transport: &mut Transport<'_>,
    handshake: &Handshake,
    extra: &[RefSpec],
    initial: bool,
    fetch_head: bool,
    interrupt: &AtomicBool,
) -> Result<RemoteHead> {
    check_interrupt(interrupt)?;
    ensure!(
        handshake.hash_kind == repo.object_hash(),
        "Remote Git object format {:?} does not match local repository {:?}",
        handshake.hash_kind,
        repo.object_hash()
    );

    let fetch_tags = remote.fetch_tags();
    let mut specs = remote.refspecs(Direction::Fetch).to_vec();
    specs.extend_from_slice(extra);
    if fetch_head {
        specs.push(
            gix::refspec::parse("HEAD".into(), gix::refspec::parse::Operation::Fetch)?.to_owned(),
        );
    }
    if fetch_tags == Tags::All {
        // Unforced tag refspec matches Git's `--tags`: moved existing tags are rejected.
        specs.push(
            gix::refspec::parse(
                "refs/tags/*:refs/tags/*".into(),
                gix::refspec::parse::Operation::Fetch,
            )?
            .to_owned(),
        );
    }

    let (mappings, fixes) = MatchGroup::from_fetch_specs(specs.iter().map(RefSpec::to_ref))
        .match_lhs(handshake.refs.iter().map(RemoteRef::item))
        .validated()
        .context("Invalid Git fetch refspec mappings")?;
    ensure!(fixes.is_empty(), "Git fetch refspec has a partial destination");

    let existing = local::reference_targets(repo)?;
    let previous_shallow = local::shallow_commits(repo)?;
    let mut shallow = previous_shallow.clone();

    let mut wants = Vec::new();
    let mut seen_wants = HashSet::new();
    let mut explicit_roots = Vec::new();
    let mut updates = HashMap::<BString, (ObjectId, bool)>::new();

    for mapping in mappings.mappings {
        check_interrupt(interrupt)?;
        let id = match mapping.lhs {
            SourceRef::ObjectId(id) => id,
            SourceRef::FullName(_) => {
                let Some(idx) = mapping.item_index else { continue };
                let Some(id) = handshake.refs[idx].id() else { continue };
                id
            }
        };
        explicit_roots.push(id);
        if !repo.has_object(id) && seen_wants.insert(id) {
            wants.push(id);
        }
        if let Some(local_name) = mapping.rhs {
            ensure!(local_name.starts_with(b"refs/"), "Git fetch cannot update a pseudo ref");
            let force =
                mappings.group.specs[mapping.spec_index].to_owned().allow_non_fast_forward();
            updates
                .entry(local_name.into_owned())
                .and_modify(|update| update.1 |= force)
                .or_insert((id, force));
        }
    }

    // For `Tags::Included`, also fetch any new annotated tag object whose peeled target is
    // already present locally, since `include-tag` only covers objects sent in this pack.
    if fetch_tags == Tags::Included {
        for reference in &handshake.refs {
            if !reference.name.starts_with(b"refs/tags/") || existing.contains_key(&reference.name)
            {
                continue;
            }
            let Some(tag_id) = reference.id() else { continue };
            let target_id = reference.peeled.unwrap_or(tag_id);
            if !repo.has_object(tag_id) && repo.has_object(target_id) && seen_wants.insert(tag_id) {
                wants.push(tag_id);
            }
        }
    }

    let keep_path = if wants.is_empty() {
        close_without_fetch(transport);
        None
    } else {
        let haves = if initial { Vec::new() } else { collect_haves(repo)? };
        let installed = match (handshake.version, transport) {
            (Protocol::V2, Transport::Http(client)) => {
                let body = build_v2_fetch_request(
                    &handshake.capabilities,
                    &wants,
                    &haves,
                    &previous_shallow,
                    fetch_tags,
                );
                let mut reader = client.post_upload_pack(Protocol::V2, body)?;
                receive_v2_pack(repo, &mut reader, handshake.hash_kind, &mut shallow, interrupt)?
            }
            (Protocol::V2, Transport::Stream { reader, writer, .. }) => {
                let body = build_v2_fetch_request(
                    &handshake.capabilities,
                    &wants,
                    &haves,
                    &previous_shallow,
                    fetch_tags,
                );
                writer.write_all(&body).context("Failed to send Git v2 fetch request")?;
                writer.flush().context("Failed to flush Git v2 fetch request")?;
                receive_v2_pack(repo, *reader, handshake.hash_kind, &mut shallow, interrupt)?
            }
            (_, Transport::Http(client)) => {
                let (body, use_sideband) = build_v1_fetch_request(
                    &handshake.capabilities,
                    &wants,
                    &haves,
                    &previous_shallow,
                    fetch_tags,
                );
                let mut reader = client.post_upload_pack(Protocol::V1, body)?;
                receive_v1_pack(
                    repo,
                    &mut reader,
                    use_sideband,
                    handshake.hash_kind,
                    &mut shallow,
                    interrupt,
                )?
            }
            (_, Transport::Stream { reader, writer, .. }) => {
                let (body, use_sideband) = build_v1_fetch_request(
                    &handshake.capabilities,
                    &wants,
                    &haves,
                    &previous_shallow,
                    fetch_tags,
                );
                writer.write_all(&body).context("Failed to send Git fetch request")?;
                writer.flush().context("Failed to flush Git fetch request")?;
                receive_v1_pack(
                    repo,
                    *reader,
                    use_sideband,
                    handshake.hash_kind,
                    &mut shallow,
                    interrupt,
                )?
            }
        };
        ensure!(
            installed.is_some(),
            "Git fetch failed: remote closed without sending expected packfile"
        );
        installed
    };

    let finish_result = (|| -> Result<RemoteHead> {
        check_interrupt(interrupt)?;

        for want in &wants {
            ensure!(
                repo.has_object(*want),
                "Git fetch incomplete: packfile missing wanted object {want}"
            );
        }

        // Auto-follow new reachable tags in `Tags::Included` mode without overwriting
        // existing local tags that may have diverged from upstream.
        if fetch_tags == Tags::Included {
            let mut candidate_tags: Vec<(&BString, ObjectId, ObjectId)> = Vec::new();
            let mut needed_targets = HashSet::new();
            for reference in &handshake.refs {
                if !reference.name.starts_with(b"refs/tags/")
                    || updates.contains_key(&reference.name)
                    || existing.contains_key(&reference.name)
                {
                    continue;
                }
                let Some(tag_id) = reference.id() else { continue };
                if !repo.has_object(tag_id) {
                    continue;
                }
                let target_id = match reference.peeled {
                    Some(peeled) => peeled,
                    None => peel_object(repo, tag_id, interrupt)?,
                };
                if !repo.has_object(target_id) {
                    continue;
                }
                needed_targets.insert(target_id);
                candidate_tags.push((&reference.name, tag_id, target_id));
            }
            if !candidate_tags.is_empty() {
                let reachable = collect_reachable_objects(
                    repo,
                    explicit_roots.iter().copied().chain(existing.values().filter_map(|target| {
                        match target {
                            Target::Object(id) => Some(*id),
                            Target::Symbolic(_) => None,
                        }
                    })),
                    &needed_targets,
                    &shallow,
                    interrupt,
                )?;
                for (name, tag_id, target_id) in candidate_tags {
                    if reachable.contains(&target_id) {
                        updates.entry(name.clone()).or_insert((tag_id, false));
                    }
                }
            }
        }

        let mut updates: Vec<_> = updates.into_iter().collect();
        crate::util::sort_stable_by(&mut updates, |a, b| a.0.cmp(&b.0));
        let mut edits = Vec::new();
        for (name, (id, force)) in updates {
            check_interrupt(interrupt)?;
            let previous = existing.get(&name);
            if previous == Some(&Target::Object(id)) {
                continue;
            }
            if name.starts_with(b"refs/heads/") {
                ensure!(
                    repo.find_object(id)?.kind == Kind::Commit,
                    "A Git branch must point to a commit"
                );
                if !initial
                    && repo.workdir().is_some()
                    && repo
                        .head()?
                        .referent_name()
                        .is_some_and(|head| head.as_bstr() == name.as_bstr())
                {
                    bail!(
                        "Git fetch rejected reference update: cannot fetch into checked-out branch {name}"
                    );
                }
            }
            if !force && let Some(Target::Object(old)) = previous {
                if name.starts_with(b"refs/tags/") {
                    bail!(
                        "Git fetch rejected reference update: existing tag {name} cannot be updated without force"
                    );
                }
                ensure!(
                    !name.starts_with(b"refs/heads/")
                        || local::is_ancestor(repo, *old, id, &shallow, interrupt)?,
                    "Git fetch rejected non-fast-forward reference update for {name}"
                );
            }
            let expected = previous
                .cloned()
                .map_or(PreviousValue::MustNotExist, PreviousValue::MustExistAndMatch);
            edits.push(RefEdit::update(name.try_into()?, Target::Object(id), expected, "fetch"));
        }

        local::update_shallow(repo, &previous_shallow, &shallow)?;
        if initial {
            apply_initial_packed_edits(repo, edits)?;
        } else {
            local::apply_edits(repo, edits)?;
        }

        let remote_names: Vec<BString> =
            handshake.refs.iter().map(|reference| reference.name.clone()).collect();
        local::prune(repo, remote.refspecs(Direction::Fetch), &remote_names)?;
        Ok(handshake.head())
    })();

    if let Some(keep) = keep_path {
        let _ = std::fs::remove_file(keep);
    }
    finish_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn is_final_v1_ack_ignores_multi_ack_modifiers() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        assert!(is_final_v1_ack(format!("ACK {oid}").as_bytes()));
        assert!(!is_final_v1_ack(format!("ACK {oid} continue").as_bytes()));
        assert!(!is_final_v1_ack(format!("ACK {oid} common").as_bytes()));
        assert!(!is_final_v1_ack(format!("ACK {oid} ready").as_bytes()));
        assert!(!is_final_v1_ack(b"ACK "));
        assert!(!is_final_v1_ack(b"NAK"));
    }

    #[test]
    fn v1_incremental_fetch_with_haves_succeeds_against_upload_pack() {
        let dir = tempfile::tempdir().unwrap();
        let origin_path = dir.path().join("origin.git");
        let work_path = dir.path().join("work");
        let local_path = dir.path().join("local.git");

        let git = |cwd: &std::path::Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .expect("git command failed to spawn");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(dir.path(), &["init", "--bare", origin_path.to_str().unwrap()]);
        git(dir.path(), &["init", work_path.to_str().unwrap()]);
        std::fs::write(work_path.join("a.txt"), "first\n").unwrap();
        git(&work_path, &["add", "a.txt"]);
        git(&work_path, &["commit", "-m", "c1"]);
        let c1 = ObjectId::from_hex(git(&work_path, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
        git(&work_path, &["push", origin_path.to_str().unwrap(), "HEAD:refs/heads/main"]);

        // Mirror initial commit into local bare repo so `local` has `c1`.
        git(
            dir.path(),
            &["clone", "--bare", origin_path.to_str().unwrap(), local_path.to_str().unwrap()],
        );

        // Push a second commit to origin so incremental fetch sends `have c1` / `want c2`.
        std::fs::write(work_path.join("b.txt"), "second\n").unwrap();
        git(&work_path, &["add", "b.txt"]);
        git(&work_path, &["commit", "-m", "c2"]);
        let c2 = ObjectId::from_hex(git(&work_path, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
        git(&work_path, &["push", origin_path.to_str().unwrap(), "HEAD:refs/heads/main"]);

        let caps = Capabilities {
            side_band_64k: true,
            side_band: true,
            ofs_delta: true,
            no_progress: true,
            thin_pack: false,
            ..Default::default()
        };
        let (body, use_sideband) =
            build_v1_fetch_request(&caps, &[c2], &[c1], &HashSet::new(), Tags::None);
        let body_str = String::from_utf8_lossy(&body);
        assert!(
            !body_str.contains("multi_ack"),
            "stateless v1 request must not advertise multi_ack: {body_str}"
        );

        let mut child = Command::new("git")
            .args(["upload-pack", "--stateless-rpc", origin_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git upload-pack");
        child.stdin.take().unwrap().write_all(&body).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "git upload-pack failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let local_repo = gix::open(&local_path).unwrap();
        let mut cursor = std::io::Cursor::new(output.stdout);
        let mut shallow = HashSet::new();
        let interrupt = AtomicBool::new(false);
        let keep = receive_v1_pack(
            &local_repo,
            &mut cursor,
            use_sideband,
            local_repo.object_hash(),
            &mut shallow,
            &interrupt,
        )
        .expect("v1 incremental fetch pack must install cleanly");
        if let Some(keep_path) = keep {
            let _ = std::fs::remove_file(keep_path);
        }
        let reopened = gix::open(&local_path).unwrap();
        assert!(reopened.has_object(c2), "fetched commit c2 must be present in local ODB");
    }
}
