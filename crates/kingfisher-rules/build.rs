use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    compress_betterleaks_words(&manifest_dir, &out_dir);
    compress_legacy_aliases(&manifest_dir, &out_dir);
}

fn write_gzip(dest: &Path, raw: &[u8]) {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(raw).expect("failed to gzip asset");
    let compressed = encoder.finish().expect("failed to finish gzip asset");
    fs::write(dest, compressed).expect("failed to write gzipped asset");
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

    write_gzip(&out_dir.join("betterleaks-words.fc.gz"), &encoded);
}

fn compress_legacy_aliases(manifest_dir: &Path, out_dir: &Path) {
    let src = manifest_dir.join("data/legacy-rule-aliases.yml");
    println!("cargo:rerun-if-changed={}", src.display());

    let raw = fs::read(&src).expect("failed to read data/legacy-rule-aliases.yml");
    write_gzip(&out_dir.join("legacy-rule-aliases.yml.gz"), &raw);
}
