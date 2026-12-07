#!/usr/bin/env python3
"""Train and build the size-optimized macOS Kingfisher CLI with the locked toolchain."""

import argparse
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import tempfile

from release_training import smoke, train

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 30_000_000
TARGETS = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}
COLD_FLAGS = (
    "-Cllvm-args=-pgso",
    "-Cllvm-args=-pgso-cold-code-only",
    "-Cllvm-args=-enable-machine-outliner=conservative-pgo",
    "-Cllvm-args=-enable-merge-functions",
    "-Cllvm-args=-hot-cold-split",
    "-Cllvm-args=-inline-cold-callsite-threshold=0",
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
    raise SystemExit("No installed macOS SDK is compatible with the Rust toolchain linker.\n"
                     + "\n".join(failures))


def rust_tools():
    rustc = os.environ.get("RUSTC", "rustc")
    host = next(line.split(": ", 1)[1] for line in output([rustc, "-vV"]).splitlines()
                if line.startswith("host: "))
    sysroot = Path(output([rustc, "--print", "sysroot"]))
    binaries = sysroot / "lib" / "rustlib" / host / "bin"
    profdata = binaries / "llvm-profdata"
    if not profdata.is_file():
        raise SystemExit("Install llvm-tools for the release Rust toolchain with "
                         "'rustup component add llvm-tools'.")
    return rustc, sysroot, binaries / "rust-lld", profdata


def sqlite_compiler(target):
    for key in (f"CC_{target}", f"CC_{target.replace('-', '_')}", "TARGET_CC", "CC"):
        if key in os.environ:
            return shlex.split(os.environ[key])
    return ["/usr/bin/cc"]


def rust_flags(target):
    if "CARGO_ENCODED_RUSTFLAGS" in os.environ:
        encoded = os.environ["CARGO_ENCODED_RUSTFLAGS"]
        return encoded.split("\x1f") if encoded else []
    target_key = f"CARGO_TARGET_{target.upper().replace('-', '_')}_RUSTFLAGS"
    return os.environ.get("RUSTFLAGS", os.environ.get(target_key, "")).split()


def build(args, target_dir, instrument_dir, stage):
    rustc, sysroot, lld, profdata = rust_tools()
    if not lld.is_file():
        raise SystemExit(f"Rust's Mach-O linker was not found at {lld}.")

    target = args.target
    deployment = output([rustc, "--print", "deployment-target", "--target", target])
    _, deployment_target = deployment.split("=", 1)
    # Keep the native C objects at the same deployment floor as the Rust binary.
    deployment_target = os.environ.get("MACOSX_DEPLOYMENT_TARGET") or deployment_target

    linker = stage / "ld64.lld"
    library_path = shlex.quote(str(sysroot / "lib"))
    wrapper(linker, f"export DYLD_LIBRARY_PATH={library_path}\n"
                    f"exec {shlex.quote(str(lld))} -flavor darwin \"$@\"\n")
    # LLD can preserve address identity with thunks on arm64 only.
    icf = "-Wl,--icf=safe_thunks" if target == "aarch64-apple-darwin" else "-Wl,--icf=safe"
    sdk = sdk_root(target, deployment_target, linker, icf,
                   stage / "link-probe.c", stage / "link-probe")
    print(f"Building {target} with macOS SDK {sdk.name} and deployment floor {deployment_target}.",
          flush=True)

    compiler = stage / "sqlite-cc"
    command = shlex.join(sqlite_compiler(target))
    # Apply -Os to SQLite's amalgamation, preserving Cargo crate identity for PGO.
    wrapper(compiler, "for argument do\n"
                      "    case \"$argument\" in\n"
                      f"        */sqlite3.c) exec {command} \"$@\" -Os ;;\n"
                      "    esac\n"
                      "done\n"
                      f"exec {command} \"$@\"\n")

    common_env = {**os.environ, "SDKROOT": str(sdk),
                  "MACOSX_DEPLOYMENT_TARGET": deployment_target}
    cargo = [os.environ.get("CARGO", "cargo"), "rustc", "--locked", "--release",
             "--target", target, "-p", "kingfisher-bin", "--bin", "kingfisher",
             "--no-default-features", "--features", args.features]
    release_relative = Path(target) / "release" / "kingfisher"
    raw_profiles = stage / "raw"
    raw_profiles.mkdir()
    extras = rust_flags(target)

    def compile_cli(build_dir, env, flags, *final_rustc_args):
        encoded = "\x1f".join((*extras, *flags))
        subprocess.run([*cargo, "--", *final_rustc_args], cwd=ROOT,
                       env={**env, "CARGO_TARGET_DIR": str(build_dir),
                            "CARGO_ENCODED_RUSTFLAGS": encoded}, check=True)

    compile_cli(instrument_dir, common_env, [f"-Cprofile-generate={instrument_dir / 'raw'}"])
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

    optimize_env = {**common_env, f"CC_{target}": str(compiler)}
    # Cargo fingerprints flags but not profile contents. Keep each optimized build isolated.
    optimize_dir = stage / "optimize"
    compile_cli(optimize_dir, optimize_env, [f"-Cprofile-use={profile}", *COLD_FLAGS],
                "-Cstrip=none", "-Clinker=/usr/bin/cc", f"-Clink-arg=--ld-path={linker}",
                f"-Clink-arg={icf}")

    optimized = stage / "kingfisher"
    shutil.copy2(optimize_dir / release_relative, optimized)
    subprocess.run(["xcrun", "strip", optimized], check=True)
    subprocess.run(["codesign", "--force", "--sign", "-", "--timestamp=none",
                    "--identifier", "kingfisher", optimized], check=True)
    subprocess.run(["codesign", "--verify", "--strict", optimized], check=True)
    architectures = output(["lipo", "-archs", optimized]).split()
    if architectures != [TARGETS[target]]:
        raise SystemExit(f"Expected a {TARGETS[target]} executable, found {architectures}.")
    libraries = output(["otool", "-L", optimized]).splitlines()[1:]
    if any(Path(line.strip().split(" (", 1)[0]).name.startswith("libsqlite3") for line in libraries):
        raise SystemExit("The optimized CLI must use bundled SQLite.")
    subprocess.run([optimized, "--version"], check=True)
    size = optimized.stat().st_size
    if size >= MAX_BYTES and args.benchmark_output is None:
        raise SystemExit(f"{target} Kingfisher is {size:,} bytes. It must be below {MAX_BYTES:,}.")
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
    parser.add_argument("--features", default="system-alloc")
    parser.add_argument("--target-dir", type=Path,
                        default=Path(os.environ.get("CARGO_TARGET_DIR", "target")))
    parser.add_argument("--benchmark-output", type=Path,
                        help="write an artifact for benchmarking outside the release path")
    args = parser.parse_args()
    if not can_run_target(TARGETS[args.target]):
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
        with tempfile.TemporaryDirectory(prefix=".kingfisher-pgo-", dir=target_dir) as directory:
            build(args, target_dir, instrument_dir, Path(directory))


if __name__ == "__main__":
    main()
