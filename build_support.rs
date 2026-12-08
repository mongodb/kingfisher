/// Pack static-PIE relocations without changing code generation or disabling ASLR.
/// The Linux x64 release toolchain's musl CRT supports DT_RELR.
pub fn pack_relative_relocations(target: &str, profile: &str, target_features: &str) -> bool {
    target == "x86_64-unknown-linux-musl"
        && profile == "release"
        && target_features.split(',').any(|feature| feature == "crt-static")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimallocTargetMode {
    MsvcCpp,
    LinuxMusl,
    LinuxOther,
    WindowsMinGw,
    WindowsOther,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MimallocBuildConfig {
    pub release_defines: bool,
    pub mode: MimallocTargetMode,
}

pub fn mimalloc_build_config(
    target_os: &str,
    target_env: &str,
    profile: &str,
    debug_info: Option<&str>,
    use_jemalloc: bool,
    system_alloc: bool,
) -> Option<MimallocBuildConfig> {
    if !matches!(target_os, "linux" | "windows") || use_jemalloc || system_alloc {
        return None;
    }

    let mode = if target_env == "msvc" {
        MimallocTargetMode::MsvcCpp
    } else if target_env == "musl" {
        MimallocTargetMode::LinuxMusl
    } else if target_os == "linux" {
        MimallocTargetMode::LinuxOther
    } else if target_os == "windows" && target_env == "gnu" {
        MimallocTargetMode::WindowsMinGw
    } else {
        MimallocTargetMode::WindowsOther
    };

    let release_defines = profile == "release" || debug_info == Some("false");
    Some(MimallocBuildConfig { release_defines, mode })
}

#[cfg(test)]
mod tests {
    use super::{
        MimallocBuildConfig, MimallocTargetMode, mimalloc_build_config, pack_relative_relocations,
    };

    #[test]
    fn packs_only_static_linux_x64_releases() {
        assert!(pack_relative_relocations(
            "x86_64-unknown-linux-musl",
            "release",
            "crt-static,sse,sse2"
        ));
        assert!(!pack_relative_relocations("x86_64-unknown-linux-musl", "debug", "crt-static"));
        assert!(!pack_relative_relocations("x86_64-unknown-linux-musl", "release", "sse,sse2"));
        assert!(!pack_relative_relocations(
            "x86_64-unknown-linux-musl",
            "release",
            "not-crt-static"
        ));
        for target in [
            "aarch64-unknown-linux-musl",
            "x86_64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-gnu",
            "aarch64-pc-windows-gnullvm",
        ] {
            assert!(!pack_relative_relocations(target, "release", "crt-static"), "{target}");
        }
    }

    #[test]
    fn mimalloc_config_matches_target_and_allocator_features() {
        assert_eq!(
            mimalloc_build_config("macos", "", "release", Some("false"), false, false),
            None
        );
        assert_eq!(
            mimalloc_build_config("linux", "gnu", "release", Some("false"), true, false),
            None
        );
        assert_eq!(
            mimalloc_build_config("linux", "gnu", "release", Some("false"), false, true),
            None
        );
        assert_eq!(
            mimalloc_build_config("windows", "gnu", "release", Some("false"), false, true),
            None
        );

        assert_eq!(
            mimalloc_build_config("windows", "gnu", "debug", Some("true"), false, false),
            Some(MimallocBuildConfig {
                release_defines: false,
                mode: MimallocTargetMode::WindowsMinGw,
            })
        );
        assert_eq!(
            mimalloc_build_config("windows", "gnu", "release", Some("true"), false, false),
            Some(MimallocBuildConfig {
                release_defines: true,
                mode: MimallocTargetMode::WindowsMinGw,
            })
        );
        assert_eq!(
            mimalloc_build_config("windows", "msvc", "release", Some("false"), false, false),
            Some(MimallocBuildConfig { release_defines: true, mode: MimallocTargetMode::MsvcCpp })
        );
        assert_eq!(
            mimalloc_build_config("linux", "musl", "release", Some("true"), false, false),
            Some(MimallocBuildConfig {
                release_defines: true,
                mode: MimallocTargetMode::LinuxMusl,
            })
        );
        assert_eq!(
            mimalloc_build_config("linux", "gnu", "debug", Some("false"), false, false),
            Some(MimallocBuildConfig {
                release_defines: true,
                mode: MimallocTargetMode::LinuxOther,
            })
        );
    }
}
