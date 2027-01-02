use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use lzma_rust2::{XzOptions, XzWriter};

mod build_support;

const BUNDLE_MAGIC: &[u8] = b"KFASS\x01";
// Shared-dictionary XZ bundle in exact slot order matching `src/embedded_assets.rs`.
// Only ship explicitly listed public viewer files; other files in docs/viewer
// (including local reports) must never become HTTP endpoints in the compiled CLI.
const BIN_TEXT_ASSETS: &[&str] = &[
    "src/access_map/aws/inventory/partitions.json",
    "src/access_map/access-map-report.html",
    "src/reporter/finding-filters.js",
    "src/reporter/html-report.css",
    "src/reporter/html-table.js",
    "docs/viewer/index.html",
    "docs/viewer/investigation-demo.json",
    "docs/viewer/sample-report.json",
    "src/cli/cli-help.json",
];

fn xz_options() -> XzOptions {
    let is_release = env::var("PROFILE").as_deref() == Ok("release");
    let mut opts = XzOptions::with_preset(if is_release { 9 } else { 1 });
    if is_release {
        opts.lzma_options.pb = 0;
        opts.lzma_options.nice_len = 273;
        opts.lzma_options.depth_limit = 0;
    }
    opts
}

fn main() {
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rustc-env=KINGFISHER_BUILD_TARGET={}", std::env::var("TARGET").unwrap());
    if build_support::pack_relative_relocations(
        &std::env::var("TARGET").unwrap(),
        &std::env::var("PROFILE").unwrap(),
        &std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default(),
    ) {
        // Restrict the linker option to the CLI, not dependencies or the SDK.
        println!("cargo:rustc-link-arg-bin=kingfisher=-Wl,-z,pack-relative-relocs");
    }
    println!(
        "cargo:rustc-env=KINGFISHER_BUILD_RUSTFLAGS={}",
        std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default()
    );
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    write_bin_asset_bundle(&out_dir.join("bin-assets.xz"))
        .expect("failed to create embedded CLI asset bundle");
}

fn write_if_changed(output: &Path, data: &[u8]) -> std::io::Result<()> {
    if fs::read(output).ok().as_deref() != Some(data) {
        fs::write(output, data)?;
    }
    Ok(())
}

fn write_bin_asset_bundle(output: &Path) -> std::io::Result<()> {
    let mut encoder = XzWriter::new(Vec::new(), xz_options())?;
    encoder.write_all(BUNDLE_MAGIC)?;

    for &rel_path in BIN_TEXT_ASSETS {
        let path = Path::new(rel_path);
        println!("cargo:rerun-if-changed={}", path.display());
        let contents = fs::read(path)?;
        let len = u32::try_from(contents.len()).expect("embedded asset exceeds bundle limit");
        encoder.write_all(&len.to_le_bytes())?;
        encoder.write_all(&contents)?;
    }

    let compressed = encoder.finish()?;
    write_if_changed(output, &compressed)
}
