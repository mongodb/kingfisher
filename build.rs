use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use flate2::{Compression, write::GzEncoder};

mod build_support;

const BUNDLE_MAGIC: &[u8] = b"KFVIEW\x01";

fn main() {
    build_mimalloc();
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
    let viewer_dir = Path::new("docs/viewer");
    println!("cargo:rerun-if-changed={}", viewer_dir.display());
    emit_rerun_for_tree(viewer_dir);

    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"))
        .join("viewer-assets.gz");
    write_viewer_bundle(viewer_dir, &output)
        .expect("failed to create embedded viewer asset bundle");
}

fn build_mimalloc() {
    let os = env::var("CARGO_CFG_TARGET_OS").expect("Cargo must set the target OS");
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let profile = env::var("PROFILE").expect("Cargo must set the build profile");
    let debug_info = env::var("DEBUG").ok();
    let Some(config) = build_support::mimalloc_build_config(
        &os,
        &target_env,
        &profile,
        debug_info.as_deref(),
        env::var_os("CARGO_FEATURE_USE_JEMALLOC").is_some(),
        env::var_os("CARGO_FEATURE_SYSTEM_ALLOC").is_some(),
    ) else {
        return;
    };

    let source = mimalloc_rich_src_v3::vendored_source_root();
    println!("cargo:rerun-if-changed={}", source.display());
    let mut build = cc::Build::new();
    build
        .include(source.join("include"))
        .file(source.join("src/static.c"))
        .define("MI_DEBUG", "0")
        .define("MI_NO_CXX_NEW_HANDLER", "1");
    if config.release_defines {
        build.define("MI_BUILD_RELEASE", None).define("NDEBUG", None);
    }

    match config.mode {
        build_support::MimallocTargetMode::MsvcCpp => {
            // MSVC and clang-cl need the C++ atomics path even for static.c.
            build.cpp(true).std("c++17").flag("/TP").flag("/Zc:__cplusplus");
        }
        build_support::MimallocTargetMode::LinuxMusl => {
            build.define("MI_LIBC_MUSL", "1").flag("-ftls-model=local-dynamic");
        }
        build_support::MimallocTargetMode::LinuxOther => {
            build.flag("-ftls-model=initial-exec");
        }
        build_support::MimallocTargetMode::WindowsMinGw => {
            // Match upstream mimalloc CMakeLists.txt (issue #976): Vista+ SRWLOCK/FLS headers.
            build.define("_WIN32_WINNT", "0x0600");
        }
        build_support::MimallocTargetMode::WindowsOther => {}
    }
    // Only Rust allocations use mimalloc. Do not enable MI_MALLOC_OVERRIDE.
    build.compile("kingfisher_mimalloc");

    if os == "windows" {
        for lib in ["psapi", "shell32", "user32", "advapi32", "bcrypt"] {
            println!("cargo:rustc-link-lib={lib}");
        }
    } else if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("arm") {
        println!("cargo:rerun-if-env-changed=DEP_ATOMIC");
        let atomic = env::var("DEP_ATOMIC").unwrap_or_else(|_| "atomic".into());
        println!("cargo:rustc-link-lib={atomic}");
    }
}

fn emit_rerun_for_tree(path: &Path) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };

    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            emit_rerun_for_tree(&p);
            continue;
        }

        println!("cargo:rerun-if-changed={}", p.display());
    }
}

fn write_viewer_bundle(viewer_dir: &Path, output: &Path) -> std::io::Result<()> {
    let mut files = Vec::new();
    collect_files(viewer_dir, &mut files)?;
    files.sort();

    let mut encoder = GzEncoder::new(fs::File::create(output)?, Compression::best());
    encoder.write_all(BUNDLE_MAGIC)?;

    for path in files {
        let relative = path
            .strip_prefix(viewer_dir)
            .expect("viewer asset path must be under viewer directory");
        // Bundle paths are used as URL paths by the viewer, which always uses
        // forward slashes regardless of the platform that built the binary.
        let name = relative.to_str().expect("viewer asset paths must be UTF-8").replace('\\', "/");
        let contents = fs::read(&path)?;
        let name_len = u32::try_from(name.len()).expect("viewer asset path exceeds bundle limit");
        let contents_len =
            u64::try_from(contents.len()).expect("viewer asset file exceeds bundle limit");

        encoder.write_all(&name_len.to_le_bytes())?;
        encoder.write_all(&contents_len.to_le_bytes())?;
        encoder.write_all(name.as_bytes())?;
        encoder.write_all(&contents)?;
    }

    encoder.write_all(&0_u32.to_le_bytes())?;
    encoder.finish()?;
    Ok(())
}

fn collect_files(path: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files(&path, files)?;
        } else {
            files.push(path);
        }
    }
    Ok(())
}
