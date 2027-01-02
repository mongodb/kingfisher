#!/usr/bin/env python3
"""Build the size-optimized macOS Kingfisher CLI with the locked toolchain."""

import argparse
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile

from release_training import smoke, train

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 30_000_000
TARGETS = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}
C_UNWIND_FLAGS = "-fno-asynchronous-unwind-tables -fno-unwind-tables"
COMMON_RUST_FLAGS = (
    "-Cforce-unwind-tables=no",
    # On x86_64-apple-darwin LLVM defaults to --emit-dwarf-unwind=always, which emits
    # ~20,000 empty 32-byte DWARF FDEs for frameless MachineOutliner stubs (~810 KiB).
    # Restricting DWARF unwind to functions without compact unwind matches arm64 and
    # cuts __eh_frame + __unwind_info back to ~63 KiB.
    "-Cllvm-args=--emit-dwarf-unwind=no-compact-unwind",
    "-Cllvm-args=--emit-compact-unwind-non-canonical",
)
NO_PGO_SIZE_FLAGS = (
    "-Cllvm-args=-enable-machine-outliner",
    "-Cllvm-args=-machine-outliner-reruns=2",
    "-Cllvm-args=-outliner-leaf-descendants",
    "-Cllvm-args=-enable-linkonceodr-outlining",
    "-Cllvm-args=-enable-merge-functions",
    "-Cllvm-args=-mergefunc-use-aliases",
    "-Cllvm-args=-enable-global-merge",
    "-Cllvm-args=-global-merge-on-const",
    "-Cllvm-args=--inline-threshold=5",
)
PGO_PREINLINE_FLAGS = (
    "-Cllvm-args=--disable-preinline",
)
PGO_COLD_FLAGS = (
    *PGO_PREINLINE_FLAGS,
    "-Cllvm-args=-pgso",
    "-Cllvm-args=-pgso-cold-code-only=false",
    "-Cllvm-args=-pgso-cold-code-only-for-instr-pgo=false",
    "-Cllvm-args=-pgso-lwss-only=false",
    "-Cllvm-args=-pgso-cutoff-instr-prof=500000",
    "-Cllvm-args=-profile-summary-cutoff-hot=500000",
    "-Cllvm-args=-profile-summary-cutoff-cold=650000",
    "-Cllvm-args=-icp-allow-hot-only",
    "-Cllvm-args=-enable-machine-outliner",
    "-Cllvm-args=-machine-outliner-reruns=2",
    "-Cllvm-args=-outliner-leaf-descendants",
    "-Cllvm-args=-enable-linkonceodr-outlining",
    "-Cllvm-args=-enable-merge-functions",
    "-Cllvm-args=-mergefunc-use-aliases",
    "-Cllvm-args=-enable-global-merge",
    "-Cllvm-args=-global-merge-on-const",
    "-Cllvm-args=-inline-cold-callsite-threshold=0",
    "-Cllvm-args=--inline-threshold=5",
    "-Cllvm-args=--inlinehint-threshold=5",
    "-Cllvm-args=--locally-hot-callsite-threshold=5",
    "-Cllvm-args=--hot-callsite-threshold=15",
)


def output(args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def wrapper(path, body):
    path.write_text("#!/bin/sh\nset -eu\n" + body, encoding="utf-8")
    path.chmod(0o755)


def sdk_root(target, deployment_target, linker, icf, source, executable):
    """Select an installed SDK that the toolchain's Mach-O linker can consume."""
    selected = Path(output(["xcrun", "--sdk", "macosx", "--show-sdk-path"]))
    explicit_sdk = os.environ.get("SDKROOT")
    if explicit_sdk and Path(explicit_sdk).resolve() != selected.resolve():
        candidates = [Path(explicit_sdk)]
    else:
        command_line_tools = Path("/Library/Developer/CommandLineTools/SDKs")
        alternate_sdks = Path("/Applications").glob(
            "Xcode*.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX*.sdk"
        )
        candidates = [selected, *sorted(command_line_tools.glob("MacOSX*.sdk"), reverse=True),
                      *sorted(alternate_sdks, reverse=True)]
    source.write_text("int main(void) { return 0; }\n", encoding="ascii")
    failures = []
    for sdk in dict.fromkeys(candidate.resolve() for candidate in candidates):
        result = subprocess.run(
            [
                "/usr/bin/cc", "-arch", TARGETS[target], f"-mmacosx-version-min={deployment_target}",
                "-isysroot", sdk, f"--ld-path={linker}", icf,
                source, "-o", executable,
            ],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if result.returncode == 0:
            return sdk
        failures.append(f"{sdk}: " + "\n".join(result.stdout.strip().splitlines()[:8]))
    raise RuntimeError("No installed macOS SDK is compatible with the Rust toolchain linker.\n"
                       + "\n".join(failures))


def rust_tools(require_profdata):
    rustc = os.environ.get("RUSTC", "rustc")
    host = next(line.split(": ", 1)[1] for line in output([rustc, "-vV"]).splitlines()
                if line.startswith("host: "))
    sysroot = Path(output([rustc, "--print", "sysroot"]))
    binaries = sysroot / "lib" / "rustlib" / host / "bin"
    profdata = binaries / "llvm-profdata"
    if require_profdata and not profdata.is_file():
        raise SystemExit("Install llvm-tools for the release Rust toolchain with "
                         "'rustup component add llvm-tools'.")
    return rustc, sysroot, binaries / "rust-lld", (profdata if profdata.is_file() else None)


def rust_flags(target):
    if "CARGO_ENCODED_RUSTFLAGS" in os.environ:
        encoded = os.environ["CARGO_ENCODED_RUSTFLAGS"]
        return encoded.split("\x1f") if encoded else []
    target_key = f"CARGO_TARGET_{target.upper().replace('-', '_')}_RUSTFLAGS"
    return os.environ.get("RUSTFLAGS", os.environ.get(target_key, "")).split()


def remap_flags(sysroot):
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    flags = [
        f"--remap-path-prefix={ROOT}=.",
        f"--remap-path-prefix={cargo_home}=/cargo",
    ]
    registry_root = cargo_home / "registry" / "src"
    if registry_root.is_dir():
        # rustc applies the last matching remap rule, so specific registry dirs follow cargo_home.
        for registry in sorted(registry_root.glob("index.crates.io-*")):
            if registry.is_dir():
                flags.append(f"--remap-path-prefix={registry.resolve()}=/cargo")
    rust_src = sysroot / "lib" / "rustlib" / "src" / "rust"
    flags.append(f"--remap-path-prefix={rust_src}=/rust")
    return tuple(flags)


def with_c_unwind_flags(env, target):
    updated = dict(env)
    # Strip C unwind tables while leaving CXXFLAGS untouched for any C++ dependencies.
    for key in ("CFLAGS", f"CFLAGS_{target.replace('-', '_')}"):
        if key == "CFLAGS" or key in updated:
            existing = updated.get(key, "").strip()
            updated[key] = f"{existing} {C_UNWIND_FLAGS}".strip()
    return updated


def build(args, target_dir, instrument_dir, stage):
    use_pgo = not args.no_pgo
    rustc, sysroot, lld, profdata = rust_tools(require_profdata=use_pgo)

    target = args.target
    deployment = output([rustc, "--print", "deployment-target", "--target", target])
    _, deployment_target = deployment.split("=", 1)
    # Keep the native C objects at the same deployment floor as the Rust binary.
    deployment_target = os.environ.get("MACOSX_DEPLOYMENT_TARGET") or deployment_target

    use_lld = not args.no_icf
    linker = None
    icf = None
    sdk = None
    if use_lld:
        if not lld.is_file():
            if use_pgo:
                raise SystemExit(f"Rust's Mach-O linker was not found at {lld}.")
            print(f"Warning: {lld} not found; falling back to Apple ld without ICF.",
                  file=sys.stderr, flush=True)
            use_lld = False
        else:
            linker = instrument_dir / "ld64.lld"
            library_path = shlex.quote(str(sysroot / "lib"))
            wrapper(linker, f"export DYLD_LIBRARY_PATH={library_path}\n"
                            f"exec {shlex.quote(str(lld))} -flavor darwin \"$@\"\n")
            # LLD can preserve address identity with thunks on arm64 only.
            icf = "-Wl,--icf=safe_thunks" if target == "aarch64-apple-darwin" else "-Wl,--icf=safe"
            try:
                sdk = sdk_root(target, deployment_target, linker, icf,
                               stage / "link-probe.c", stage / "link-probe")
            except RuntimeError as error:
                if use_pgo:
                    raise SystemExit(str(error)) from error
                print(f"Warning: {error}\nFalling back to Apple ld without ICF.",
                      file=sys.stderr, flush=True)
                use_lld = False

    common_env = with_c_unwind_flags(
        {**os.environ, "MACOSX_DEPLOYMENT_TARGET": deployment_target},
        target,
    )
    if sdk is not None:
        common_env["SDKROOT"] = str(sdk)
        print(f"Building {target} with macOS SDK {sdk.name}, deployment floor {deployment_target}, "
              f"and rust-lld ({icf}).", flush=True)
    else:
        print(f"Building {target} with Apple ld and deployment floor {deployment_target}.",
              flush=True)

    cargo_bin = os.environ.get("CARGO", "cargo")
    subprocess.run([cargo_bin, "fetch", "--locked", "--target", target],
                   cwd=ROOT, env=common_env, check=True)
    cargo = [cargo_bin, "rustc", "--locked", "--release",
             "--target", target, "-p", "kingfisher-bin", "--bin", "kingfisher",
             "--no-default-features", "--features", args.features]
    release_relative = Path(target) / "release" / "kingfisher"
    extras = (*rust_flags(target), *remap_flags(sysroot))

    def compile_cli(build_dir, env, flags, *final_rustc_args):
        encoded = "\x1f".join((*extras, *flags))
        run_env = {**env, "CARGO_TARGET_DIR": str(build_dir),
                   "CARGO_ENCODED_RUSTFLAGS": encoded}
        run_env.pop("RUSTFLAGS", None)
        subprocess.run([*cargo, "--", *final_rustc_args], cwd=ROOT,
                       env=run_env, check=True)

    lld_args = (
        ("-Cstrip=none", "-Clinker=/usr/bin/cc", f"-Clink-arg=--ld-path={linker}",
         f"-Clink-arg={icf}", "-Clink-arg=-Wl,--tail-merge-strings",
         "-Clink-arg=-Wl,-no_exported_symbols",
         "-Clink-arg=-Wl,-no_function_starts",
         "-Clink-arg=-Wl,-no_data_in_code_info")
        if use_lld
        else ()
    )

    if use_pgo:
        raw_profiles = stage / "raw"
        raw_profiles.mkdir()
        compile_cli(
            instrument_dir,
            common_env,
            [f"-Cprofile-generate={instrument_dir / 'raw'}", *PGO_PREINLINE_FLAGS],
        )
        train_env = {
            **common_env,
            "LLVM_PROFILE_FILE": str(raw_profiles / "%m-%p.profraw"),
            "KF_RULE_CACHE_DIR": str(stage / "rule-cache"),
        }
        train(instrument_dir / release_relative, stage, train_env)
        profile = stage / "kingfisher.profdata"
        profiles = sorted(raw_profiles.glob("*.profraw"))
        if not profiles:
            raise SystemExit("The training runs produced no LLVM profile data.")
        subprocess.run([profdata, "merge", "-o", profile, *profiles], cwd=ROOT, check=True)

        # Cargo fingerprints flags but not profile contents. Keep each optimized build isolated.
        build_dir = stage / "optimize"
        compile_cli(build_dir, common_env,
                    [f"-Cprofile-use={profile}", *COMMON_RUST_FLAGS, *PGO_COLD_FLAGS],
                    *lld_args)
    else:
        # Keep the unstripped/unsigned intermediate binary isolated from target_dir so
        # --benchmark-output and failed strip/codesign/smoke checks never clobber the release path.
        build_dir = stage / "optimize"
        # On Intel Macs an inline-hint threshold of 12 saves one 4 KiB text
        # page in the stripped CLI. Keep the measured ARM64 threshold.
        hint_threshold = 12 if target == "x86_64-apple-darwin" else 15
        flags = [
            *COMMON_RUST_FLAGS, *NO_PGO_SIZE_FLAGS,
            f"-Cllvm-args=--inlinehint-threshold={hint_threshold}",
            "-Cllvm-args=--hot-callsite-threshold=80",
        ]
        compile_cli(build_dir, common_env, flags, *lld_args)

    optimized = stage / "kingfisher"
    shutil.copy2(build_dir / release_relative, optimized)
    if use_lld:
        subprocess.run(["xcrun", "strip", optimized], check=True)
        # Apple Silicon requires an ad-hoc signature after stripping; x86_64 matches Apple ld
        # (unsigned) to avoid ~190 KiB of 4 KiB page hashes in LC_CODE_SIGNATURE.
        if target == "aarch64-apple-darwin":
            subprocess.run(["codesign", "--force", "--sign", "-", "--timestamp=none",
                            "--identifier", "kingfisher", optimized], check=True)
            subprocess.run(["codesign", "--verify", "--strict", optimized], check=True)
    architectures = output(["lipo", "-archs", optimized]).split()
    if architectures != [TARGETS[target]]:
        raise SystemExit(f"Expected a {TARGETS[target]} executable, found {architectures}.")
    libraries = output(["otool", "-L", optimized]).splitlines()[1:]
    if any(Path(line.strip().split(" (", 1)[0]).name.startswith("libsqlite3") for line in libraries):
        raise SystemExit("The optimized CLI must not dynamically link libsqlite3.")
    size = optimized.stat().st_size
    if size >= MAX_BYTES and args.benchmark_output is None:
        raise SystemExit(f"{target} Kingfisher is {size:,} bytes. It must be below {MAX_BYTES:,}.")
    if can_run_target(TARGETS[target]):
        subprocess.run([optimized, "--version"], check=True)
        smoke(optimized, stage, common_env)

    destination = args.benchmark_output or (target_dir / release_relative)
    destination.parent.mkdir(parents=True, exist_ok=True)
    # RUNNER_TEMP and the Cargo target directory can be on different filesystems.
    with tempfile.TemporaryDirectory(prefix=".kingfisher-install-", dir=destination.parent) as install:
        staged = Path(install) / "kingfisher"
        shutil.copy2(optimized, staged)
        os.replace(staged, destination)
    print(f"{destination}: {size:,} bytes", flush=True)


def can_run_target(architecture):
    if platform.system() != "Darwin":
        return False
    host = platform.machine()
    if host == architecture:
        return True
    if host == "arm64" and architecture == "x86_64":
        return subprocess.run(["/usr/bin/arch", "-x86_64", "/usr/bin/true"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--features", default="use-mimalloc")
    parser.add_argument("--target-dir", type=Path,
                        default=Path(os.environ.get("CARGO_TARGET_DIR", "target")))
    parser.add_argument("--benchmark-output", type=Path,
                        help="write an artifact for benchmarking outside the release path")
    parser.add_argument("--no-pgo", action="store_true",
                        help="skip PGO training and apply release linker ICF and unwind stripping")
    parser.add_argument("--no-icf", action="store_true",
                        help="disable rust-lld Mach-O ICF and use Apple ld")
    args = parser.parse_args()
    if not args.no_pgo and not can_run_target(TARGETS[args.target]):
        parser.error(f"PGO training for {args.target} must be able to run {TARGETS[args.target]} "
                     "macOS executables. Intel training also works through Rosetta.")

    import fcntl

    target_dir = (ROOT / args.target_dir).resolve()
    if args.benchmark_output is not None:
        args.benchmark_output = args.benchmark_output.resolve()
        release_paths = [
            directory / target / "release" / "kingfisher"
            for directory in {target_dir, (ROOT / "target").resolve()}
            for target in (*TARGETS, "")
        ]
        if any(args.benchmark_output == path.resolve() for path in release_paths):
            parser.error("--benchmark-output must differ from the release path.")
    instrument_dir = target_dir / "macos-release-pgo" / args.target
    instrument_dir.mkdir(parents=True, exist_ok=True)
    # Serialize uses of the same runner binary and destination across builds of this target.
    with (instrument_dir / ".release.lock").open("wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(prefix=".kingfisher-release-", dir=target_dir) as directory:
            build(args, target_dir, instrument_dir, Path(directory))


if __name__ == "__main__":
    main()
