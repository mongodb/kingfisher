use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use flate2::read::GzDecoder;
use lzma_rust2::{XzOptions, XzWriter};

fn xz_options(lc: Option<u32>) -> XzOptions {
    let is_release = env::var("PROFILE").as_deref() == Ok("release");
    let mut opts = XzOptions::with_preset(if is_release { 9 } else { 1 });
    if is_release {
        if let Some(lc) = lc {
            opts.lzma_options.lc = lc;
            opts.lzma_options.lp = 0;
        }
        opts.lzma_options.pb = 0;
        opts.lzma_options.nice_len = 273;
        opts.lzma_options.depth_limit = 0;
    }
    opts
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rustc-check-cfg=cfg(kingfisher_rules_bundled_assets)");
    println!("cargo:rustc-cfg=kingfisher_rules_bundled_assets");

    // Pack text/rule payloads into one shared-dictionary `.xz` archive so
    // `builtin-rules` and `betterleaks.toml` share LZMA2 matches while startup
    // still streams only slot 0 (`builtin-rules`).
    write_rules_assets_archive(&manifest_dir, &out_dir);

    // Byte-aligned binary tiered ranks compress better with `lc=0, pb=0`.
    transcode_gz_to_xz(
        &manifest_dir.join("data/cl100k-base.bin.gz"),
        &out_dir.join("cl100k-base.bin.xz"),
        Some(0),
    );

    compress_betterleaks_words(&manifest_dir, &out_dir);
}

fn write_xz(dest: &Path, raw: &[u8], lc: Option<u32>) {
    let mut encoder = XzWriter::new(Vec::new(), xz_options(lc)).expect("create xz encoder");
    encoder.write_all(raw).expect("failed to xz-compress asset");
    let compressed = encoder.finish().expect("failed to finish xz asset");
    if fs::read(dest).ok().as_deref() != Some(compressed.as_slice()) {
        fs::write(dest, compressed).expect("failed to write xz asset");
    }
}

fn read_asset(path: &Path, gzipped: bool) -> Vec<u8> {
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    if !gzipped {
        return bytes;
    }
    let mut raw = Vec::new();
    GzDecoder::new(bytes.as_slice())
        .read_to_end(&mut raw)
        .unwrap_or_else(|e| panic!("failed to gunzip {}: {e}", path.display()));
    raw
}

fn json_escape_utf8(bytes: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).expect("embedded UTF-8 asset must be valid UTF-8");
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 8 + 2);
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex[((code >> 4) & 0xf) as usize],
                    hex[(code & 0xf) as usize],
                ]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
    out
}

fn write_rules_assets_archive(manifest_dir: &Path, out_dir: &Path) {
    // Slot order must match `ASSET_*` constants in `src/defaults.rs`.
    // Slot 3 (`betterleaks.toml`) is JSON-string-escaped so its regexes and multiline
    // expressions share the exact `\\` and `\n` byte sequences with slot 0 (`builtin-rules`)
    // in the shared LZMA2 dictionary while decoding back byte-for-byte identically.
    let slots = [
        ("generated/builtin-rules.gz", true, false),
        ("data/legacy-rule-aliases.yml", false, false),
        ("data/bip39-english.txt.gz", true, false),
        ("data/betterleaks.toml.gz", true, true),
    ];
    let mut framed = Vec::new();
    for (rel, gzipped, json_string_escaped) in slots {
        let mut data = read_asset(&manifest_dir.join(rel), gzipped);
        if json_string_escaped {
            data = json_escape_utf8(&data);
        }
        let len = u32::try_from(data.len()).expect("embedded asset exceeds u32 length");
        framed.extend_from_slice(&len.to_le_bytes());
        framed.extend_from_slice(&data);
    }
    write_xz(&out_dir.join("rules-assets.xz"), &framed, None);
}

fn transcode_gz_to_xz(src: &Path, dest: &Path, lc: Option<u32>) {
    let raw = read_asset(src, true);
    write_xz(dest, &raw, lc);
}

fn compress_betterleaks_words(manifest_dir: &Path, out_dir: &Path) {
    let src = manifest_dir.join("data/betterleaks-words.txt.gz");
    println!("cargo:rerun-if-changed={}", src.display());

    let gz_bytes = fs::read(&src).expect("failed to read data/betterleaks-words.txt.gz");
    let mut text = String::new();
    GzDecoder::new(gz_bytes.as_slice())
        .read_to_string(&mut text)
        .expect("bundled Betterleaks wordlist is valid gzip/UTF-8");

    let mut words: Vec<&str> = text.lines().filter(|w| !w.is_empty()).collect();
    words.sort_unstable();
    words.dedup();

    // Front-coded stream: each entry is [lcp_len + 1: u8][suffix UTF-8 bytes][0x00].
    // Encoding lcp_len as 1..=255 ensures 0x00 appears strictly as the entry terminator.
    let mut encoded = Vec::with_capacity(text.len() / 2);
    let mut prev: &[u8] = &[];
    for word in words {
        let bytes = word.as_bytes();
        assert!(!bytes.contains(&0), "bundled Betterleaks wordlist must not contain NUL bytes");
        let lcp = prev.iter().zip(bytes.iter()).take_while(|(a, b)| a == b).count().min(254);
        encoded.push((lcp + 1) as u8);
        encoded.extend_from_slice(&bytes[lcp..]);
        encoded.push(0);
        prev = bytes;
    }

    write_xz(&out_dir.join("betterleaks-words.fc.xz"), &encoded, None);
}
