//! Lightweight pure-Rust RFC 3986 URL parser and `application/x-www-form-urlencoded` codec.
//!
//! Replaces the `url` crate (and its `idna`/`icu_*` Unicode tables) across the workspace
//! while providing the full `Url` and `form_urlencoded` surface needed for HTTP validation,
//! blast-radius mapping, remote source fetching, and Git URL handling.

use std::borrow::Borrow;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::{Index, RangeFrom};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Percent-encoding set for a single URL path segment (matches WHATWG path-segment encoding
/// plus `/` and `\` so pushed segments cannot inject extra path separators or backslashes).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'`')
    .add(b'{')
    .add(b'}');

/// Percent-encoding set for userinfo parsed from a URL and userinfo setters
/// (`set_username` / `set_password`, preserving existing `%XX` escapes to match WHATWG URL).
const RAW_USERINFO_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Percent-encoding set for raw path characters (preserves existing `%` and `/`, encodes `\`).
const RAW_PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'`')
    .add(b'{')
    .add(b'}');

/// Percent-encoding set for raw query characters (preserves existing `%`, `&`, `=`, `+`).
const RAW_QUERY_ENCODE_SET: &AsciiSet = &CONTROLS.add(b' ').add(b'"').add(b'#').add(b'<').add(b'>');

/// Percent-encoding set for fragment characters (encodes controls, spaces, and unsafe delimiters).
const RAW_FRAGMENT_ENCODE_SET: &AsciiSet =
    &CONTROLS.add(b' ').add(b'"').add(b'<').add(b'>').add(b'`');

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(&'static str);

impl ParseError {
    pub fn is_relative_without_base(&self) -> bool {
        self.0 == "relative URL without a base"
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    BeforePath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host<S = String> {
    Domain(S),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl<S: fmt::Display> fmt::Display for Host<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(d) => fmt::Display::fmt(d, f),
            Self::Ipv4(ip) => fmt::Display::fmt(ip, f),
            Self::Ipv6(ip) => write!(f, "[{ip}]"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    Opaque(u64),
    Tuple(String, Host<String>, u16),
}

impl Origin {
    pub fn ascii_serialization(&self) -> String {
        match self {
            Self::Opaque(_) => "null".to_string(),
            Self::Tuple(scheme, host, port) => {
                if default_port_for_scheme(scheme) == Some(*port) {
                    format!("{scheme}://{host}")
                } else {
                    format!("{scheme}://{host}:{port}")
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Url {
    scheme: String,
    has_authority: bool,
    username: String,
    password: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
    serialized: String,
    path_start: usize,
}

impl Serialize for Url {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Url {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

fn is_special_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp")
}

fn strip_trim(input: &str) -> Result<&str, ParseError> {
    let trimmed = input.trim_matches(|c: char| c.is_ascii_control() || c == ' ');
    if trimmed.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n' | b'\t')) {
        return Err(ParseError("invalid control character in URL"));
    }
    Ok(trimmed)
}

fn parse_scheme(input: &str) -> Option<(String, &str)> {
    let colon = input.find(':')?;
    let raw = &input[..colon];
    let mut bytes = raw.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    Some((raw.to_ascii_lowercase(), &input[colon + 1..]))
}

fn split_fragment(input: &str) -> (&str, Option<&str>) {
    match input.find('#') {
        Some(idx) => (&input[..idx], Some(&input[idx + 1..])),
        None => (input, None),
    }
}

fn split_query(input: &str) -> (&str, Option<&str>) {
    match input.find('?') {
        Some(idx) => (&input[..idx], Some(&input[idx + 1..])),
        None => (input, None),
    }
}

fn is_single_dot_segment(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

fn is_double_dot_segment(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

fn normalize_path(raw: &str, special: bool) -> String {
    let encoded = utf8_percent_encode(raw, RAW_PATH_ENCODE_SET).to_string();
    if encoded.is_empty() {
        return if special { "/".to_string() } else { String::new() };
    }
    let leading_slash = encoded.starts_with('/');
    let trailing_slash = encoded.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    let mut last_was_dot = false;

    for (idx, seg) in encoded.split('/').enumerate() {
        if seg.is_empty() {
            if !leading_slash || idx > 0 {
                segments.push("");
            }
            last_was_dot = false;
        } else if is_single_dot_segment(seg) {
            last_was_dot = true;
        } else if is_double_dot_segment(seg) {
            segments.pop();
            last_was_dot = true;
        } else {
            segments.push(seg);
            last_was_dot = false;
        }
    }
    if trailing_slash && segments.last() == Some(&"") {
        segments.pop();
    }

    let mut out = String::with_capacity(encoded.len().max(1));
    if leading_slash || special {
        out.push('/');
    }
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    if (trailing_slash || last_was_dot) && (!out.ends_with('/') || !segments.is_empty()) {
        out.push('/');
    }
    out
}

fn parse_port(port_str: &str, special: bool) -> Result<Option<u16>, ParseError> {
    if port_str.is_empty() {
        return Ok(None);
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError("invalid port"));
    }
    let port = port_str.parse::<u16>().map_err(|_| ParseError("invalid port"))?;
    if special && port == 0 {
        return Err(ParseError("invalid port"));
    }
    Ok(Some(port))
}

fn ends_in_ipv4_number(last: &str) -> bool {
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    last.strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn parse_ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

fn canonicalize_special_host(raw_host: &str) -> Result<String, ParseError> {
    let lower = raw_host.to_ascii_lowercase();
    let mut parts: Vec<&str> = lower.split('.').collect();
    if parts.last() == Some(&"") {
        if parts.len() > 1 {
            parts.pop();
        } else {
            return Err(ParseError("empty host"));
        }
    }
    if parts.iter().any(|p| p.is_empty()) {
        return Err(ParseError("invalid host label"));
    }
    let last = *parts.last().ok_or(ParseError("empty host"))?;
    if !ends_in_ipv4_number(last) {
        return Ok(lower);
    }
    if parts.len() > 4 {
        return Err(ParseError("invalid IPv4 address"));
    }
    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        let n = parse_ipv4_number(part).ok_or(ParseError("invalid IPv4 address"))?;
        nums.push(n);
    }
    for &n in &nums[..nums.len() - 1] {
        if n > 255 {
            return Err(ParseError("invalid IPv4 address"));
        }
    }
    let shift = (5 - nums.len()) as u32;
    let last_max = 1u64 << (8 * shift);
    let last_num = *nums.last().unwrap();
    if last_num >= last_max {
        return Err(ParseError("invalid IPv4 address"));
    }
    let mut ipv4 = last_num as u32;
    for (idx, &n) in nums[..nums.len() - 1].iter().enumerate() {
        ipv4 |= (n as u32) << (8 * (3 - idx));
    }
    Ok(Ipv4Addr::from(ipv4).to_string())
}

fn parse_host_port(
    hostport: &str,
    special: bool,
) -> Result<(Option<String>, Option<u16>), ParseError> {
    if hostport.is_empty() {
        if special {
            return Err(ParseError("empty host"));
        }
        return Ok((None, None));
    }
    if let Some(after_bracket) = hostport.strip_prefix('[') {
        let close = after_bracket.find(']').ok_or(ParseError("unclosed IPv6 literal"))?;
        let inner = &after_bracket[..close];
        let ip: Ipv6Addr = inner.parse().map_err(|_| ParseError("invalid IPv6 address"))?;
        let rest = &after_bracket[close + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            parse_port(port_str, special)?
        } else {
            return Err(ParseError("unexpected characters after IPv6 literal"));
        };
        return Ok((Some(format!("[{ip}]")), port));
    }

    let (raw_host, port, has_colon) = if let Some(colon) = hostport.rfind(':') {
        let maybe_host = &hostport[..colon];
        let maybe_port = &hostport[colon + 1..];
        if maybe_host.contains(':') {
            return Err(ParseError("invalid host"));
        }
        (maybe_host, parse_port(maybe_port, special)?, true)
    } else {
        (hostport, None, false)
    };

    if raw_host.is_empty() {
        if special || has_colon || port.is_some() {
            return Err(ParseError("empty host"));
        }
        return Ok((None, None));
    }
    if special && !raw_host.is_ascii() {
        return Err(ParseError("non-ASCII host not supported"));
    }
    if raw_host.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b'/' | b'\\'
                    | b'?'
                    | b'#'
                    | b'@'
                    | b'['
                    | b']'
                    | b'<'
                    | b'>'
                    | b'"'
                    | b'`'
                    | b'{'
                    | b'}'
                    | b'|'
                    | b'^'
            )
            || (special && b == b'%')
    }) {
        return Err(ParseError("invalid host character"));
    }
    let host = if special {
        canonicalize_special_host(raw_host)?
    } else if raw_host.is_ascii() {
        raw_host.to_ascii_lowercase()
    } else {
        raw_host.to_string()
    };
    Ok((Some(host), port))
}

impl Url {
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let cleaned = strip_trim(input)?;
        let (scheme, after_scheme) =
            parse_scheme(cleaned).ok_or(ParseError("relative URL without a base"))?;
        let special = is_special_scheme(&scheme);
        let (before_frag, fragment) = split_fragment(after_scheme);
        let (before_query, query) = split_query(before_frag);

        let (has_authority, username, password, host, mut port, path) = if let Some(after_slashes) =
            before_query.strip_prefix("//")
        {
            let auth_end = after_slashes.find('/').unwrap_or(after_slashes.len());
            let authority = &after_slashes[..auth_end];
            if special && authority.contains('\\') {
                return Err(ParseError("invalid backslash in authority"));
            }
            let raw_path = &after_slashes[auth_end..];

            let (userinfo, hostport) = match authority.rfind('@') {
                Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
                None => (None, authority),
            };
            let (username, password) = match userinfo {
                Some(info) => match info.find(':') {
                    Some(colon) => (
                        utf8_percent_encode(&info[..colon], RAW_USERINFO_ENCODE_SET).to_string(),
                        Some(
                            utf8_percent_encode(&info[colon + 1..], RAW_USERINFO_ENCODE_SET)
                                .to_string(),
                        ),
                    ),
                    None => (utf8_percent_encode(info, RAW_USERINFO_ENCODE_SET).to_string(), None),
                },
                None => (String::new(), None),
            };
            let (host, port) = parse_host_port(hostport, special)?;
            if host.is_none() && (!username.is_empty() || password.is_some() || port.is_some()) {
                return Err(ParseError("empty host with userinfo or port"));
            }
            if scheme == "file" && (!username.is_empty() || password.is_some() || port.is_some()) {
                return Err(ParseError("file URL cannot have userinfo or port"));
            }
            let norm_path = if special || scheme == "file" {
                normalize_path(raw_path, true)
            } else if raw_path.is_empty() {
                String::new()
            } else {
                normalize_path(raw_path, false)
            };
            (true, username, password, host, port, norm_path)
        } else {
            if special {
                return Err(ParseError("missing '//' in special URL"));
            }
            (false, String::new(), None, None, None, before_query.to_string())
        };

        if let (Some(p), Some(def)) = (port, default_port_for_scheme(&scheme))
            && p == def
        {
            port = None;
        }

        let query = query.map(|q| utf8_percent_encode(q, RAW_QUERY_ENCODE_SET).to_string());
        let fragment =
            fragment.map(|f| utf8_percent_encode(f, RAW_FRAGMENT_ENCODE_SET).to_string());

        let mut url = Self {
            scheme,
            has_authority,
            username,
            password,
            host,
            port,
            path,
            query,
            fragment,
            serialized: String::new(),
            path_start: 0,
        };
        url.rebuild();
        Ok(url)
    }

    pub fn parse_with_params<I, K, V>(input: &str, iter: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: std::borrow::Borrow<(K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut url = Self::parse(input)?;
        {
            let mut pairs = url.query_pairs_mut();
            for item in iter {
                let (k, v) = item.borrow();
                pairs.append_pair(k.as_ref(), v.as_ref());
            }
        }
        Ok(url)
    }

    #[allow(clippy::result_unit_err)]
    pub fn from_file_path<P: AsRef<Path>>(path: P) -> Result<Self, ()> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(());
        }
        let s = path.to_str().ok_or(())?;
        let raw = {
            #[cfg(windows)]
            {
                let encode_segments = |rest: &str| {
                    rest.split(['\\', '/'])
                        .map(|seg| utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string())
                        .collect::<Vec<_>>()
                        .join("/")
                };
                if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
                    let (host, rest) = unc.split_once(['\\', '/']).ok_or(())?;
                    if host.is_empty() {
                        return Err(());
                    }
                    format!("file://{host}/{}", encode_segments(rest))
                } else {
                    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(s);
                    if let Some(unc) = trimmed.strip_prefix(r"\\") {
                        let (host, rest) = unc.split_once(['\\', '/']).ok_or(())?;
                        if host.is_empty() {
                            return Err(());
                        }
                        format!("file://{host}/{}", encode_segments(rest))
                    } else if trimmed.len() >= 2
                        && trimmed.as_bytes()[0].is_ascii_alphabetic()
                        && trimmed.as_bytes()[1] == b':'
                    {
                        let drive = &trimmed[..2];
                        let rest = trimmed[2..].trim_start_matches(['\\', '/']);
                        format!("file:///{drive}/{}", encode_segments(rest))
                    } else {
                        return Err(());
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let rest = s.strip_prefix('/').ok_or(())?;
                let encoded = rest
                    .split('/')
                    .map(|seg| utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                format!("file:///{encoded}")
            }
        };
        Self::parse(&raw).map_err(|_| ())
    }

    #[allow(clippy::result_unit_err)]
    pub fn from_directory_path<P: AsRef<Path>>(path: P) -> Result<Self, ()> {
        let mut url = Self::from_file_path(path)?;
        if !url.path.ends_with('/') {
            url.path.push('/');
            url.rebuild();
        }
        Ok(url)
    }

    #[allow(clippy::result_unit_err)]
    pub fn to_file_path(&self) -> Result<PathBuf, ()> {
        if self.scheme != "file"
            || !self.has_authority
            || !self.username.is_empty()
            || self.password.is_some()
            || self.port.is_some()
        {
            return Err(());
        }
        let decoded = percent_decode_str(&self.path).decode_utf8().map_err(|_| ())?;
        if decoded.contains('\0') {
            return Err(());
        }
        let host = self.host.as_deref().unwrap_or("");
        #[cfg(windows)]
        {
            if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
                if decoded.is_empty() || !decoded.starts_with('/') {
                    return Err(());
                }
                return Ok(PathBuf::from(format!("\\\\{host}{}", decoded.replace('/', "\\"))));
            }
            let stripped = decoded.strip_prefix('/').unwrap_or(&decoded);
            if stripped.len() >= 2
                && stripped.as_bytes()[0].is_ascii_alphabetic()
                && stripped.as_bytes()[1] == b':'
                && (stripped.len() == 2 || stripped.as_bytes()[2] == b'/')
            {
                return Ok(PathBuf::from(stripped.replace('/', "\\")));
            }
            Err(())
        }
        #[cfg(not(windows))]
        {
            if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
                return Err(());
            }
            if !decoded.starts_with('/') {
                return Err(());
            }
            Ok(PathBuf::from(decoded.into_owned()))
        }
    }

    fn rebuild(&mut self) {
        let mut s = String::with_capacity(
            self.scheme.len()
                + self.host.as_deref().map_or(0, str::len)
                + self.path.len()
                + self.query.as_deref().map_or(0, |q| q.len() + 1)
                + 16,
        );
        s.push_str(&self.scheme);
        s.push(':');
        if self.has_authority {
            s.push_str("//");
            if !self.username.is_empty() || self.password.is_some() {
                s.push_str(&self.username);
                if let Some(ref pw) = self.password {
                    s.push(':');
                    s.push_str(pw);
                }
                s.push('@');
            }
            if let Some(ref host) = self.host {
                s.push_str(host);
            }
            if let Some(port) = self.port {
                s.push(':');
                s.push_str(&port.to_string());
            }
        }
        self.path_start = s.len();
        s.push_str(&self.path);
        if let Some(ref q) = self.query {
            s.push('?');
            s.push_str(q);
        }
        if let Some(ref frag) = self.fragment {
            s.push('#');
            s.push_str(frag);
        }
        self.serialized = s;
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn has_authority(&self) -> bool {
        self.has_authority
    }

    pub fn cannot_be_a_base(&self) -> bool {
        !self.has_authority
    }

    pub fn has_host(&self) -> bool {
        self.host.is_some()
    }

    pub fn host_str(&self) -> Option<&str> {
        self.host.as_deref()
    }

    pub fn host(&self) -> Option<Host<&str>> {
        let h = self.host.as_deref()?;
        if let Some(inner) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            && let Ok(ip) = inner.parse::<Ipv6Addr>()
        {
            return Some(Host::Ipv6(ip));
        }
        if let Ok(ip) = h.parse::<Ipv4Addr>() {
            return Some(Host::Ipv4(ip));
        }
        Some(Host::Domain(h))
    }

    pub fn domain(&self) -> Option<&str> {
        match self.host()? {
            Host::Domain(d) => Some(d),
            _ => None,
        }
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn port_or_known_default(&self) -> Option<u16> {
        self.port.or_else(|| default_port_for_scheme(&self.scheme))
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn path_segments(&self) -> Option<std::str::Split<'_, char>> {
        if !self.has_authority {
            return None;
        }
        let trimmed = self.path.strip_prefix('/').unwrap_or(&self.path);
        Some(trimmed.split('/'))
    }

    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    pub fn into_string(self) -> String {
        self.serialized
    }

    pub fn origin(&self) -> Origin {
        static NEXT_OPAQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        if is_special_scheme(&self.scheme)
            && let Some(host) = self.host()
            && let Some(port) = self.port_or_known_default()
        {
            let owned_host = match host {
                Host::Domain(d) => Host::Domain(d.to_string()),
                Host::Ipv4(ip) => Host::Ipv4(ip),
                Host::Ipv6(ip) => Host::Ipv6(ip),
            };
            return Origin::Tuple(self.scheme.clone(), owned_host, port);
        }
        Origin::Opaque(NEXT_OPAQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }

    #[allow(clippy::result_unit_err)]
    pub fn set_scheme(&mut self, scheme: &str) -> Result<(), ()> {
        let mut bytes = scheme.bytes();
        let first = bytes.next().ok_or(())?;
        if !first.is_ascii_alphabetic()
            || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(());
        }
        let lower = scheme.to_ascii_lowercase();
        if is_special_scheme(&lower) != is_special_scheme(&self.scheme) {
            return Err(());
        }
        self.scheme = lower;
        if let (Some(p), Some(def)) = (self.port, default_port_for_scheme(&self.scheme))
            && p == def
        {
            self.port = None;
        }
        self.rebuild();
        Ok(())
    }

    pub fn set_host(&mut self, host: Option<&str>) -> Result<(), ParseError> {
        if !self.has_authority {
            return Err(ParseError("cannot set host on opaque URL"));
        }
        let special = is_special_scheme(&self.scheme);
        let has_creds_or_port =
            !self.username.is_empty() || self.password.is_some() || self.port.is_some();
        match host {
            None | Some("") => {
                if special || has_creds_or_port {
                    return Err(ParseError("empty host"));
                }
                self.host = None;
            }
            Some(raw) => {
                if raw.starts_with('[') {
                    let close = raw.find(']').ok_or(ParseError("unclosed IPv6 literal"))?;
                    if close + 1 != raw.len() {
                        return Err(ParseError("unexpected characters after IPv6 literal"));
                    }
                } else if raw.contains(':') {
                    return Err(ParseError("unexpected port in host"));
                }
                let (parsed, parsed_port) = parse_host_port(raw, special)?;
                if parsed_port.is_some() {
                    return Err(ParseError("unexpected port in host"));
                }
                self.host = parsed;
            }
        }
        self.rebuild();
        Ok(())
    }

    #[allow(clippy::result_unit_err)]
    pub fn set_port(&mut self, port: Option<u16>) -> Result<(), ()> {
        if !self.has_authority || self.host.is_none() {
            return Err(());
        }
        if let Some(p) = port {
            if is_special_scheme(&self.scheme) && p == 0 {
                return Err(());
            }
            if default_port_for_scheme(&self.scheme) == Some(p) {
                self.port = None;
            } else {
                self.port = Some(p);
            }
        } else {
            self.port = None;
        }
        self.rebuild();
        Ok(())
    }

    pub fn set_path(&mut self, path: &str) {
        if !self.has_authority {
            return;
        }
        let force_root = is_special_scheme(&self.scheme) || self.scheme == "file";
        let with_slash = if path.is_empty() {
            if force_root { "/".to_string() } else { String::new() }
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        self.path = normalize_path(&with_slash, force_root);
        self.rebuild();
    }

    pub fn set_query(&mut self, query: Option<&str>) {
        self.query = query.map(|q| utf8_percent_encode(q, RAW_QUERY_ENCODE_SET).to_string());
        self.rebuild();
    }

    pub fn set_fragment(&mut self, fragment: Option<&str>) {
        self.fragment =
            fragment.map(|f| utf8_percent_encode(f, RAW_FRAGMENT_ENCODE_SET).to_string());
        self.rebuild();
    }

    #[allow(clippy::result_unit_err)]
    pub fn set_username(&mut self, username: &str) -> Result<(), ()> {
        if !self.has_authority || self.host.is_none() || self.scheme == "file" {
            return Err(());
        }
        self.username = utf8_percent_encode(username, RAW_USERINFO_ENCODE_SET).to_string();
        self.rebuild();
        Ok(())
    }

    #[allow(clippy::result_unit_err)]
    pub fn set_password(&mut self, password: Option<&str>) -> Result<(), ()> {
        if !self.has_authority || self.host.is_none() || self.scheme == "file" {
            return Err(());
        }
        self.password =
            password.map(|pw| utf8_percent_encode(pw, RAW_USERINFO_ENCODE_SET).to_string());
        self.rebuild();
        Ok(())
    }

    pub fn query_pairs(&self) -> form_urlencoded::Parse<'_> {
        form_urlencoded::parse(self.query.as_deref().unwrap_or("").as_bytes())
    }

    pub fn query_pairs_mut(&mut self) -> QueryPairsMut<'_> {
        QueryPairsMut { url: self }
    }

    #[allow(clippy::result_unit_err)]
    pub fn path_segments_mut(&mut self) -> Result<PathSegmentsMut<'_>, ()> {
        if !self.has_authority {
            return Err(());
        }
        Ok(PathSegmentsMut { url: self })
    }

    pub fn join(&self, input: &str) -> Result<Self, ParseError> {
        let cleaned = strip_trim(input)?;
        if cleaned.is_empty() {
            let mut out = self.clone();
            out.fragment = None;
            out.rebuild();
            return Ok(out);
        }
        if parse_scheme(cleaned).is_some() {
            return Self::parse(cleaned);
        }
        if !self.has_authority {
            return Err(ParseError("cannot join onto opaque URL"));
        }
        let special = is_special_scheme(&self.scheme);
        if special && (cleaned.starts_with('\\') || cleaned.starts_with("/\\")) {
            return Err(ParseError("invalid backslash in relative URL"));
        }
        if cleaned.starts_with("//") {
            return Self::parse(&format!("{}:{cleaned}", self.scheme));
        }
        let mut out = self.clone();
        if let Some(frag) = cleaned.strip_prefix('#') {
            out.fragment = Some(utf8_percent_encode(frag, RAW_FRAGMENT_ENCODE_SET).to_string());
            out.rebuild();
            return Ok(out);
        }
        let (before_frag, fragment) = split_fragment(cleaned);
        let (raw_path, query) = split_query(before_frag);
        out.fragment =
            fragment.map(|f| utf8_percent_encode(f, RAW_FRAGMENT_ENCODE_SET).to_string());
        if raw_path.is_empty() {
            if let Some(q) = query {
                out.query = Some(utf8_percent_encode(q, RAW_QUERY_ENCODE_SET).to_string());
            }
            out.rebuild();
            return Ok(out);
        }
        let combined = if raw_path.starts_with('/') {
            raw_path.to_string()
        } else {
            let base_dir = match out.path.rfind('/') {
                Some(idx) => &out.path[..=idx],
                None => "/",
            };
            format!("{base_dir}{raw_path}")
        };
        out.path = normalize_path(&combined, special);
        out.query = query.map(|q| utf8_percent_encode(q, RAW_QUERY_ENCODE_SET).to_string());
        out.rebuild();
        Ok(out)
    }
}

impl AsRef<str> for Url {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<Url> for String {
    fn from(url: Url) -> Self {
        url.serialized
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.serialized)
    }
}

impl FromStr for Url {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Index<RangeFrom<Position>> for Url {
    type Output = str;

    fn index(&self, index: RangeFrom<Position>) -> &Self::Output {
        match index.start {
            Position::BeforePath => &self.serialized[self.path_start..],
        }
    }
}

pub struct QueryPairsMut<'a> {
    url: &'a mut Url,
}

impl<'a> QueryPairsMut<'a> {
    pub fn append_pair(&mut self, name: &str, value: &str) -> &mut Self {
        let q = self.url.query.get_or_insert_with(String::new);
        if !q.is_empty() {
            q.push('&');
        }
        form_urlencoded::append_encoded(q, name.as_bytes());
        q.push('=');
        form_urlencoded::append_encoded(q, value.as_bytes());
        self
    }

    pub fn extend_pairs<I, K, V>(&mut self, iter: I) -> &mut Self
    where
        I: IntoIterator,
        I::Item: std::borrow::Borrow<(K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for item in iter {
            let (k, v) = item.borrow();
            self.append_pair(k.as_ref(), v.as_ref());
        }
        self
    }

    pub fn clear(&mut self) -> &mut Self {
        self.url.query = None;
        self
    }

    pub fn finish(&mut self) -> &mut Url {
        self.url.rebuild();
        self.url
    }
}

impl Drop for QueryPairsMut<'_> {
    fn drop(&mut self) {
        self.url.rebuild();
    }
}

pub struct PathSegmentsMut<'a> {
    url: &'a mut Url,
}

impl<'a> PathSegmentsMut<'a> {
    pub fn clear(&mut self) -> &mut Self {
        self.url.path.clear();
        if is_special_scheme(&self.url.scheme) {
            self.url.path.push('/');
        }
        self
    }

    pub fn pop_if_empty(&mut self) -> &mut Self {
        if self.url.path.len() > 1 && self.url.path.ends_with('/') {
            self.url.path.pop();
        }
        self
    }

    pub fn push(&mut self, segment: &str) -> &mut Self {
        if matches!(segment, "." | "..") {
            return self;
        }
        let encoded = utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string();
        if self.url.path.is_empty() || self.url.path.len() > 1 {
            self.url.path.push('/');
        }
        self.url.path.push_str(&encoded);
        self
    }

    pub fn extend<I>(&mut self, segments: I) -> &mut Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        for seg in segments {
            self.push(seg.as_ref());
        }
        self
    }
}

impl Drop for PathSegmentsMut<'_> {
    fn drop(&mut self) {
        if self.url.path.is_empty() && is_special_scheme(&self.url.scheme) {
            self.url.path.push('/');
        }
        self.url.rebuild();
    }
}

pub mod form_urlencoded {
    use std::borrow::{Borrow, Cow};

    use percent_encoding::percent_decode;

    pub struct Parse<'a> {
        input: &'a [u8],
    }

    pub fn parse(input: &[u8]) -> Parse<'_> {
        Parse { input }
    }

    fn decode_component(raw: &[u8]) -> Cow<'_, str> {
        if !raw.contains(&b'+') && !raw.contains(&b'%') {
            return String::from_utf8_lossy(raw);
        }
        let replaced: Cow<'_, [u8]> = if raw.contains(&b'+') {
            Cow::Owned(raw.iter().map(|&b| if b == b'+' { b' ' } else { b }).collect())
        } else {
            Cow::Borrowed(raw)
        };
        let decoded: Vec<u8> = percent_decode(&replaced).collect();
        Cow::Owned(String::from_utf8_lossy(&decoded).into_owned())
    }

    impl<'a> Iterator for Parse<'a> {
        type Item = (Cow<'a, str>, Cow<'a, str>);

        fn next(&mut self) -> Option<Self::Item> {
            loop {
                if self.input.is_empty() {
                    return None;
                }
                let (part, rest) = match self.input.iter().position(|&b| b == b'&') {
                    Some(idx) => (&self.input[..idx], &self.input[idx + 1..]),
                    None => (self.input, &[][..]),
                };
                self.input = rest;
                if part.is_empty() {
                    continue;
                }
                let (name, value) = match part.iter().position(|&b| b == b'=') {
                    Some(eq) => (&part[..eq], &part[eq + 1..]),
                    None => (part, &[][..]),
                };
                return Some((decode_component(name), decode_component(value)));
            }
        }
    }

    impl<'a> Parse<'a> {
        pub fn into_owned(self) -> impl Iterator<Item = (String, String)> + 'a {
            self.map(|(k, v)| (k.into_owned(), v.into_owned()))
        }
    }

    pub(super) fn append_encoded(out: &mut String, bytes: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for &b in bytes {
            match b {
                b' ' => out.push('+'),
                b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => {
                    out.push(b as char);
                }
                _ => {
                    out.push('%');
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
            }
        }
    }

    pub fn byte_serialize(input: &[u8]) -> std::iter::Once<String> {
        let mut out = String::with_capacity(input.len());
        append_encoded(&mut out, input);
        std::iter::once(out)
    }

    pub struct Serializer {
        target: String,
        start_position: usize,
    }

    impl Serializer {
        pub fn new(target: String) -> Self {
            let start_position = target.len();
            Self { target, start_position }
        }

        pub fn append_pair(&mut self, name: &str, value: &str) -> &mut Self {
            if self.target.len() > self.start_position {
                self.target.push('&');
            }
            append_encoded(&mut self.target, name.as_bytes());
            self.target.push('=');
            append_encoded(&mut self.target, value.as_bytes());
            self
        }

        pub fn extend_pairs<I, K, V>(&mut self, iter: I) -> &mut Self
        where
            I: IntoIterator,
            I::Item: std::borrow::Borrow<(K, V)>,
            K: AsRef<str>,
            V: AsRef<str>,
        {
            for item in iter {
                let (k, v) = item.borrow();
                self.append_pair(k.as_ref(), v.as_ref());
            }
            self
        }

        pub fn finish(&mut self) -> String {
            std::mem::take(&mut self.target)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_special_urls_ipv6_userinfo_and_default_ports() {
        let u = Url::parse("HTTPS://Example.COM:443").unwrap();
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.host_str(), Some("example.com"));
        assert_eq!(u.port(), None);
        assert_eq!(u.port_or_known_default(), Some(443));
        assert_eq!(u.path(), "/");
        assert_eq!(u.as_str(), "https://example.com/");
        assert_eq!(u.origin().ascii_serialization(), "https://example.com");

        let v6 = Url::parse("http://user:p@ss@[::1]:8080/a/b/../c?x=1&y=2#frag").unwrap();
        assert_eq!(v6.username(), "user");
        assert_eq!(v6.password(), Some("p%40ss"));
        assert_eq!(v6.host_str(), Some("[::1]"));
        assert_eq!(v6.port(), Some(8080));
        assert_eq!(v6.path(), "/a/c");
        assert_eq!(v6.query(), Some("x=1&y=2"));
        assert_eq!(v6.fragment(), Some("frag"));
        assert_eq!(&v6[Position::BeforePath..], "/a/c?x=1&y=2#frag");
        assert_eq!(v6.origin().ascii_serialization(), "http://[::1]:8080");
    }

    #[test]
    fn join_path_segments_and_query_pairs_roundtrip() {
        let base = Url::parse("https://api.example.com/v1/items/").unwrap();
        assert_eq!(base.join("user").unwrap().as_str(), "https://api.example.com/v1/items/user");
        assert_eq!(
            base.join("/v2/auth?k=v").unwrap().as_str(),
            "https://api.example.com/v2/auth?k=v"
        );

        let mut u = Url::parse("https://dev.azure.com/").unwrap();
        u.path_segments_mut().unwrap().push("my org").push("proj");
        u.query_pairs_mut().append_pair("api-version", "7.1");
        assert_eq!(u.as_str(), "https://dev.azure.com/my%20org/proj?api-version=7.1");

        let mut enc = form_urlencoded::Serializer::new(String::new());
        let body =
            enc.append_pair("grant_type", "client credentials").append_pair("a", "b/c").finish();
        assert_eq!(body, "grant_type=client+credentials&a=b%2Fc");
        let parsed: Vec<(String, String)> = form_urlencoded::parse(body.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            parsed,
            vec![("grant_type".into(), "client credentials".into()), ("a".into(), "b/c".into()),]
        );
    }

    #[test]
    fn normalizes_percent_encoded_dot_segments_and_file_paths() {
        assert_eq!(
            Url::parse("https://example.com/a/%2e%2e/b/%2E/c").unwrap().as_str(),
            "https://example.com/b/c"
        );
        assert!(Url::parse("file:/etc/passwd").unwrap().to_file_path().is_err());
        #[cfg(not(windows))]
        {
            assert!(Url::parse("file://evil.example/etc/passwd").unwrap().to_file_path().is_err());
            let tricky = Path::new("/tmp/a#b?c%20d");
            let url = Url::from_file_path(tricky).unwrap();
            assert_eq!(url.query(), None);
            assert_eq!(url.fragment(), None);
            assert_eq!(url.to_file_path().unwrap(), tricky);
        }
        #[cfg(windows)]
        {
            let unc = Url::from_file_path(r"\\server\share\dir\a#b?c%20d").unwrap();
            assert_eq!(unc.host_str(), Some("server"));
            assert_eq!(unc.to_file_path().unwrap(), PathBuf::from(r"\\server\share\dir\a#b?c%20d"));
            assert!(Url::parse("file:///1:/invalid").unwrap().to_file_path().is_err());
        }
    }

    #[test]
    fn enforces_host_userinfo_path_and_form_serializer_invariants() {
        let mut u = Url::parse("ssh://example.com/org/repo.git").unwrap();
        u.set_username("git%2540name").unwrap();
        assert_eq!(u.username(), "git%2540name");
        let existing_user = u.username().to_string();
        u.set_username(&existing_user).unwrap();
        assert_eq!(u.username(), "git%2540name");
        u.set_password(Some("p%20w")).unwrap();
        assert_eq!(u.password(), Some("p%20w"));

        assert!(Url::parse("https://example.com").unwrap().set_host(Some("example.com:")).is_err());
        assert!(Url::parse("https://example.com").unwrap().set_host(Some("[::1]:")).is_err());
        assert!(Url::parse("ssh://example.com/r").unwrap().set_host(Some(":")).is_err());
        assert!(Url::parse("ssh://user:pass@host:22/repo").unwrap().set_host(None).is_err());
        assert!(Url::parse("ssh://user:pass@:22/repo").is_err());
        assert!(Url::parse("postgres://:5432/db").is_err());
        assert!(Url::parse("file://user:pass@localhost:8080/etc/passwd").is_err());

        let mut opaque = Url::parse("mailto:a@b").unwrap();
        opaque.set_path("x?q=1#f");
        assert_eq!(opaque.as_str(), "mailto:a@b");

        let mut file_url = Url::parse("file:///etc/passwd").unwrap();
        file_url.set_path("");
        assert_eq!(file_url.as_str(), "file:///");

        let qs = form_urlencoded::Serializer::new("https://example.com?".to_string())
            .append_pair("a", "1")
            .append_pair("b", "2")
            .finish();
        assert_eq!(qs, "https://example.com?a=1&b=2");
    }
}
