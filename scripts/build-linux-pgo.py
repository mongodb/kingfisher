#!/usr/bin/env python3
"""Build an experimental Linux PGO binary without installing it as a release."""

import argparse
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from release_training import ROOT, smoke, train


TARGETS = {
    "aarch64-unknown-linux-musl": ("aarch64", "AArch64"),
    "x86_64-unknown-linux-musl": ("x86_64", "Advanced Micro Devices X86-64"),
}
PREINLINE_FLAGS = (
    "-Cllvm-args=--disable-preinline",
)
COLD_FLAGS = (
    *PREINLINE_FLAGS,
    "-Cllvm-args=-pgso",
    "-Cllvm-args=-pgso-cold-code-only=false",
    "-Cllvm-args=-pgso-cold-code-only-for-instr-pgo=false",
    "-Cllvm-args=-pgso-lwss-only=false",
    "-Cllvm-args=-pgso-cutoff-instr-prof=500000",
    "-Cllvm-args=-profile-summary-cutoff-hot=500000",
    "-Cllvm-args=-profile-summary-cutoff-cold=650000",
    "-Cllvm-args=-icp-allow-hot-only",
    "-Cllvm-args=-enable-merge-functions",
    "-Cllvm-args=-mergefunc-use-aliases",
    "-Cllvm-args=-hot-cold-split",
    "-Cllvm-args=-inline-cold-callsite-threshold=0",
    "-Cllvm-args=--inlinehint-threshold=5",
    "-Cllvm-args=--locally-hot-callsite-threshold=5",
    "-Cllvm-args=--hot-callsite-threshold=15",
)
PROFILE_ERROR = re.compile(
    r"hash mismatch|control flow change detected|profile data (?:may be out of date|is inconsistent)|"
    r"(?:invalid|malformed|corrupt(?:ed)?) (?:llvm )?(?:instrumentation )?profile", re.IGNORECASE,
)


def run_build(command, env, log, memory):
    with log.open("w", encoding="utf-8") as report:
        result = subprocess.run(
            ["time", "-f", "wall_seconds=%e\npeak_rss_kib=%M", "-o", memory, *command],
            cwd=ROOT, env=env, stdout=report, stderr=subprocess.STDOUT,
        )
    if result.returncode:
        tail = "\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-15:])
        raise SystemExit(f"Build failed with exit {result.returncode}. See {log}.\n{tail}")


def verify_elf(binary, target, env):
    header = subprocess.check_output(["readelf", "-hW", binary], env=env, text=True)
    layout = subprocess.check_output(["readelf", "-lWd", binary], env=env, text=True)
    machine = re.search(r"(?m)^\s*Machine:\s*(.+)$", header)
    if machine is None or machine[1] != TARGETS[target][1] or re.search(r"\b(?:INTERP|NEEDED)\b", layout):
        raise SystemExit(f"Expected a statically linked {target} executable.")
    if target == "x86_64-unknown-linux-musl" and (
        not re.search(r"(?m)^\s*Type:\s*DYN\b", header) or "(RELR)" not in layout
    ):
        raise SystemExit("The x64 Linux candidate must be static PIE with RELR relocations.")


def build(args, work):
    rustc = os.environ.get("RUSTC", "rustc")
    version = subprocess.check_output([rustc, "-vV"], cwd=ROOT, text=True)
    host = next(line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: "))
    sysroot = subprocess.check_output([rustc, "--print", "sysroot"], cwd=ROOT, text=True).strip()
    profdata = Path(sysroot) / "lib" / "rustlib" / host / "bin" / "llvm-profdata"
    if not profdata.is_file():
        raise SystemExit("Install llvm-tools for the release Rust toolchain with 'rustup component add llvm-tools'.")

    target_dir = work / "cargo"
    release = target_dir / args.target / "release" / "kingfisher"
    raw = work / "raw"
    raw.mkdir()
    lto, codegen_units = ("fat", "1") if args.cold_code else ("thin", "2")
    common = {
        **{key: value for key, value in os.environ.items() if key != "LLVM_PROFILE_FILE"},
        "LC_ALL": "C",
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_PROFILE_RELEASE_OPT_LEVEL": "3",
        "CARGO_PROFILE_RELEASE_LTO": lto,
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": codegen_units,
        "PKG_CONFIG_ALLOW_CROSS": "1",
    }
    flags = ("-Ctarget-feature=+crt-static", "-Cllvm-args=-no-pgo-warn-mismatch=false",
             "-Cllvm-args=-no-pgo-warn-mismatch-comdat-weak=false")
    if args.cold_code:
        flags += COLD_FLAGS
    cargo = [os.environ.get("CARGO", "cargo"), "build", "--locked", "--release",
             "--target", args.target, "--jobs", str(args.jobs), "-p", "kingfisher-bin", "--bin", "kingfisher"]
    if args.offline:
        cargo.append("--offline")
    (args.output_dir / "rustc.txt").write_text(version, encoding="utf-8")

    def compile_phase(name, extra_flags):
        print(f"Building {name} {args.target} CLI with {lto} LTO (codegen units {codegen_units}).", flush=True)
        env = {**common, "CARGO_ENCODED_RUSTFLAGS": "\x1f".join((*flags, *extra_flags))}
        log = args.output_dir / f"{name}.log"
        run_build(cargo, env, log, args.output_dir / f"{name}-memory.txt")
        return log

    inst_flags = (f"-Cprofile-generate={raw}", *PREINLINE_FLAGS) if args.cold_code else (f"-Cprofile-generate={raw}",)
    compile_phase("instrumented", inst_flags)
    corpus = work / "corpus"
    corpus.mkdir()
    train(release, corpus, {**common, "LLVM_PROFILE_FILE": str(raw / "%m-%p.profraw"),
                            "KF_RULE_CACHE_DIR": str(work / "rule-cache")})
    profiles = sorted(raw.glob("*.profraw"))
    if not profiles:
        raise SystemExit("The offline training runs produced no LLVM profiles.")
    profile = args.output_dir / "kingfisher.profdata"
    subprocess.run([profdata, "merge", "--failure-mode=any", "--num-threads=1", "-o", profile, *profiles],
                   cwd=ROOT, check=True)
    shutil.rmtree(raw)
    shutil.rmtree(target_dir)

    log = compile_phase("optimized", (f"-Cprofile-use={profile}",))
    if PROFILE_ERROR.search(log.read_text(encoding="utf-8", errors="replace")):
        raise SystemExit(f"LLVM reported an incompatible profile. See {log}.")
    verify_elf(release, args.target, common)
    smoke(release, corpus, common)
    candidate = args.output_dir / "kingfisher-pgo"
    release.replace(candidate)
    print(f"{candidate}: {candidate.stat().st_size:,} bytes. Compare against a standard release before enabling PGO.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--output-dir", required=True, type=Path, help="new directory for the candidate and diagnostics")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--cold-code", action="store_true", help="size-optimize cold code with fat LTO")
    parser.add_argument("--offline", action="store_true", help="use cached Rust and native dependencies")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if platform.system() != "Linux" or platform.machine() != TARGETS[args.target][0]:
        parser.error(f"run on Linux capable of executing {args.target} binaries")
    args.output_dir = args.output_dir.resolve()
    try:
        args.output_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error(f"output directory already exists: {args.output_dir}")
    with tempfile.TemporaryDirectory(prefix="build-", dir=args.output_dir) as temporary:
        build(args, Path(temporary))


if __name__ == "__main__":
    main()
