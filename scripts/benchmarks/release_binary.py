#!/usr/bin/env python3
"""Compare two release binaries on synthetic, offline workloads."""

import argparse
from collections import Counter
from contextlib import closing, suppress
from dataclasses import dataclass
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time

from repository_scans import digest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_training import pdf_document  # noqa: E402


RULES = r"""rules:
  - name: Synthetic release benchmark token
    id: release-benchmark.synthetic-token
    pattern: 'release_fixture_([a-f0-9]{32})\b'
    confidence: high
    visible: true
    examples:
      - 'release_fixture_9f3d21bdd1ae4d5dd441a95b95d229af'
"""
CONTEXT_RULES = r"""rules:
  - id: release-benchmark.keyword
    name: Synthetic source keyword
    pattern: '(acme_[A-Z0-9]{8})'
    confidence: medium
    keywords: [AUTHSOURCE]
    examples:
      - 'AUTHSOURCE acme_Q7M2V8L4'
    negative_examples:
      - 'acme_Q7M2V8L4'
  - id: release-benchmark.markup
    name: Synthetic markup context
    pattern: '(?:password|secret)=(demo_[a-z0-9]{16})'
    confidence: high
    examples:
      - 'password=demo_a9c3f8a23b89f7d2'
    negative_examples:
      - 'password=demo_a9c3f8a23b89'
"""
BENIGN = b"Ordinary text used to measure scan throughput. " * 17


@dataclass(frozen=True)
class Workload:
    target: Path
    arguments: tuple[str, ...]
    findings: int
    expected_blobs: int | None = None
    output_format: str = "json"


def token(index):
    return "release_fixture_" + hashlib.blake2s(str(index).encode(), digest_size=16).hexdigest()


def fixture_corpus(root, environment):
    rules = root / "rules.yml"
    rules.write_text(RULES, encoding="utf-8")
    custom = ("--load-builtins=false", "--rules-path", str(rules), "--no-base64")
    cold = root / "cold.txt"
    cold.write_bytes(BENIGN)
    dense = root / "dense.txt"
    dense.write_bytes("".join(f"token = {token(index)}\n" for index in range(36_000)).encode())

    context_rules = root / "context.yml"
    context_rules.write_text(CONTEXT_RULES, encoding="utf-8")
    context = ("--load-builtins=false", "--rules-path", str(context_rules), "--no-base64")
    # Every candidate misses its local keyword, forcing a source-wide fallback.
    absent = root / "absent.txt"
    absent.write_bytes("".join(f"acme_A9{i:06X}\n" for i in range(16_384)).encode())
    # Only the attribute should survive verification. Keep the input below 2 MiB.
    markup = root / "dense.html"
    comments = "".join(f"password=demo_a9c3{i:08x}f7d2\n" for i in range(32_768))
    markup.write_bytes(('<html><body><input data-config="password=demo_q8r2m6v4c9x7z3k5"><!--\n'
                        + comments + '--></body></html>').encode())

    clean = root / "files"
    clean.mkdir()
    archive = root / "clean.tar"
    with tarfile.open(archive, "w") as stream:
        for index in range(5_000):
            name = f"file-{index:05}.txt"
            body = str(index).encode() + b" " + BENIGN
            (clean / name).write_bytes(body)
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            stream.addfile(entry, io.BytesIO(body))

    sqlite = root / "tables.sqlite"
    with closing(sqlite3.connect(sqlite)) as database, database:
        for table in range(4):
            name = f"records_{table}"
            database.execute(f"CREATE TABLE {name} (body TEXT, marker TEXT)")
            rows = (("x" * 2_048, token(table * 2_048 + index) if index % 128 == 0 else "")
                    for index in range(2_048))
            database.executemany(f"INSERT INTO {name} VALUES (?, ?)", rows)

    pdfs = root / "pdfs"
    pdfs.mkdir()
    for index in range(1_600):
        lines = [b"%d.%d " % (index, line) + BENIGN[:72] for line in range(60)]
        if index % 8 == 0:
            lines[30] = b"token = " + token(1_000_000 + index).encode()
        (pdfs / f"document-{index:04}.pdf").write_bytes(pdf_document(lines))

    repository = root / "history"
    repository.mkdir()
    git_template = root / "git-template"
    git_template.mkdir()
    git_env = {**environment, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z"}

    def git(*arguments):
        subprocess.run(["git", "-c", "user.name=Benchmark", "-c", "user.email=benchmark@example.invalid",
                        "-c", "commit.gpgSign=false", "-C", repository, *arguments],
                       env=git_env, check=True, stdout=subprocess.DEVNULL)

    git("init", "--quiet", "--initial-branch=main", "--object-format=sha1", "--template", git_template)
    for index in range(32):
        (repository / "source.txt").write_bytes(BENIGN * 16 + token(index).encode() + b"\n")
        git("add", "source.txt")
        git("commit", "--quiet", "-m", f"Fixture revision {index}")
    git("repack", "-adq")

    return {
        "cold-builtins": Workload(cold, ("--no-rule-cache",), 0),
        "dense": Workload(dense, custom, 36_000),
        "dense-all": Workload(dense, (*custom, "--no-dedup"), 36_000),
        "html": Workload(dense, custom, 36_000, output_format="html"),
        "keyword-miss": Workload(absent, context, 0, expected_blobs=1),
        "markup": Workload(markup, context, 1, expected_blobs=1),
        "archive": Workload(archive, custom, 0, expected_blobs=5_000),
        "files": Workload(clean, custom, 0, expected_blobs=5_000),
        # All built-in rules over the same files, after the compiled-rule cache is warm.
        "files-builtins": Workload(clean, (), 0, expected_blobs=5_000),
        "pdf": Workload(pdfs, custom, 200, expected_blobs=3_200),
        "sqlite": Workload(sqlite, custom, 64),
        # Includes the current working-tree occurrence as well as 32 commits.
        "git": Workload(repository, (*custom, "--git-history", "full", "--no-dedup"), 33),
    }


def windows_metrics(process):
    # Popen retains the process handle after wait(), so these are kernel high-water
    # marks for this child rather than periodic samples or cumulative totals.
    import ctypes
    from ctypes import wintypes

    class MemoryCounters(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in (
                "peak_working_set", "working_set", "peak_paged_pool", "paged_pool",
                "peak_nonpaged_pool", "nonpaged_pool", "pagefile", "peak_pagefile",
            )
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_memory = kernel.K32GetProcessMemoryInfo
    get_memory.argtypes = (wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD)
    get_times = kernel.GetProcessTimes
    get_times.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    counters = MemoryCounters()
    counters.size = ctypes.sizeof(counters)
    times = [wintypes.FILETIME() for _ in range(4)]
    if not get_memory(int(process._handle), ctypes.byref(counters), counters.size):
        raise ctypes.WinError(ctypes.get_last_error())
    if not get_times(int(process._handle), *(ctypes.byref(value) for value in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    cpu = sum(value.dwHighDateTime << 32 | value.dwLowDateTime for value in times[2:]) / 10_000_000
    return {"cpu_seconds": cpu, "peak_rss_bytes": counters.peak_working_set}


def scan(binary, workload, environment, report=None):
    # Verify finding identities and coverage in JSON before timing the requested reporter.
    output_format = "json" if report is not None else workload.output_format
    command = [binary, "scan", workload.target, "--no-validate", "--no-update-check", "--quiet",
               "--redact", "--jobs", "2", "--format", output_format, *workload.arguments]
    if report is not None:
        command.extend(("--output", report))
    return measured_run(command, environment)


def measured_run(command, environment, *, pipe_from=None, stdout=subprocess.DEVNULL, success=(0, 200)):
    """Measure the CLI, optionally feeding a file through a real stdin pipe."""
    binary = command[0]
    if sys.platform == "darwin":
        command = ["/usr/bin/time", "-l", *command]
    elif sys.platform.startswith("linux"):
        # A fork from Python can carry its RSS high-water mark through exec.
        # GNU time measures the benchmark from a small intermediary process.
        command = ["time", "-f", "kingfisher-bench-rss-kib=%M", "--", *command]
    with tempfile.TemporaryFile() as stderr:
        start = time.perf_counter()
        stdin = subprocess.PIPE if pipe_from is not None else None
        with subprocess.Popen(command, env=environment, stdin=stdin, stdout=stdout, stderr=stderr) as child:
            if pipe_from is not None:
                # Collect the CLI exit status and diagnostics even on early EOF.
                with suppress(BrokenPipeError), child.stdin:
                    shutil.copyfileobj(pipe_from, child.stdin, length=1 << 20)
            if sys.platform == "win32":
                child.wait()
                finished = time.perf_counter()
                metrics = windows_metrics(child)
            else:
                _, status, usage = os.wait4(child.pid, 0)
                finished = time.perf_counter()
                child.returncode = os.waitstatus_to_exitcode(status)
                resident_unit = 1 if sys.platform == "darwin" else 1024
                metrics = {"cpu_seconds": usage.ru_utime + usage.ru_stime,
                           "peak_rss_bytes": usage.ru_maxrss * resident_unit}
            metrics["wall_seconds"] = finished - start
            stderr.seek(0)
            diagnostics = stderr.read().decode(errors="replace")
            if child.returncode not in success:
                raise RuntimeError(f"{binary} exited {child.returncode}\n{diagnostics}")
    if sys.platform == "darwin":
        resident = re.search(r"(?m)^\s*(\d+)\s+maximum resident set size$", diagnostics)
        if not resident:
            raise RuntimeError(f"{binary} returned no peak resident memory measurement")
        metrics["peak_rss_bytes"] = int(resident[1])
        footprint = re.search(r"(?m)^\s*(\d+)\s+peak memory footprint$", diagnostics)
        if footprint:
            metrics["peak_footprint_bytes"] = int(footprint[1])
    elif sys.platform.startswith("linux"):
        resident = re.search(r"(?m)^kingfisher-bench-rss-kib=(\d+)$", diagnostics)
        if not resident:
            raise RuntimeError(f"{binary} returned no peak resident memory measurement from GNU time")
        metrics["peak_rss_bytes"] = int(resident[1]) * 1024
    if metrics["peak_rss_bytes"] <= 0:
        raise RuntimeError(f"{binary} returned an invalid peak resident memory measurement")
    return metrics


def report_signature(path):
    envelope = json.loads(path.read_bytes())
    identities = Counter(json.dumps((item["rule"], {
        key: value for key, value in item["finding"].items() if key not in ("snippet", "validation")
    }), sort_keys=True) for item in envelope["findings"])
    summary = envelope["metadata"]["summary"]
    summary.pop("scan_duration_seconds", None)
    coverage = {repository["key"]: {
        "status": repository["scan"]["status"], "git": repository.get("git"), "stats": repository.get("stats"),
    } for repository in (envelope.get("audit") or {}).get("repositories", [])}
    return {"findings": len(envelope["findings"]), "digest": digest(identities), "summary": summary,
            "coverage": coverage}


def compare(root, binaries, repeats, selected):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["LC_ALL"] = "C"
    workloads = fixture_corpus(root, env)
    environments = {name: {**env, "KF_RULE_CACHE_DIR": str(root / f"cache-{name}")}
                    for name in binaries}
    for name in selected or workloads:
        workload = workloads[name]
        signatures = []
        for label, binary in binaries.items():
            report = root / f"{name}-{label}.json"
            scan(binary, workload, environments[label], report)
            signatures.append(report_signature(report))
        if signatures[0] != signatures[1] or signatures[0]["findings"] != workload.findings:
            raise RuntimeError(f"Finding or coverage mismatch in {name}: {signatures}")
        blobs = signatures[0]["summary"]["blobs_scanned"]
        if workload.expected_blobs is not None and blobs != workload.expected_blobs:
            raise RuntimeError(f"{name} scanned {blobs} blobs, expected {workload.expected_blobs}")
        if blobs == 0 or any(
            repository["status"] != "completed" for repository in signatures[0]["coverage"].values()
        ):
            raise RuntimeError(f"Scan did not complete in {name}: {signatures[0]}")

        pairs = []
        for index in range(repeats):
            order = ("baseline", "candidate") if index % 2 == 0 else ("candidate", "baseline")
            pairs.append({label: scan(binaries[label], workload, environments[label]) for label in order})
        comparison = {}
        for metric in pairs[0]["baseline"]:
            before = [pair["baseline"][metric] for pair in pairs]
            after = [pair["candidate"][metric] for pair in pairs]
            changes = [100 * (new / old - 1) for old, new in zip(before, after) if old]
            comparison[metric] = {"baseline_median": statistics.median(before),
                                  "candidate_median": statistics.median(after),
                                  "paired_change_pct": statistics.median(changes) if changes else None}
        yield name, {"comparison": comparison, "signature": signatures[0], "pairs": pairs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--repeats", type=int, default=9)
    parser.add_argument("--case", action="append",
                        choices=("cold-builtins", "dense", "dense-all", "html", "keyword-miss",
                                 "markup", "archive", "files",
                                 "files-builtins", "pdf", "sqlite", "git"))
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--allow-version-mismatch", action="store_true",
                        help="compare releases; findings and coverage must still match")
    parser.add_argument("--max-slowdown-percent", type=float,
                        help="fail if any workload exceeds this paired median wall-time increase")
    parser.add_argument("--max-memory-increase-percent", type=float,
                        help="fail if any workload exceeds this paired median peak memory increase")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    limits = {}
    for option in ("max_slowdown_percent", "max_memory_increase_percent"):
        limit = getattr(args, option)
        if limit is not None:
            if not math.isfinite(limit) or limit < 0:
                parser.error(f"--{option.replace('_', '-')} must be finite and nonnegative")
            limits[option] = limit
    metric_limits = {
        "wall_seconds": ("wall time", args.max_slowdown_percent),
        "peak_rss_bytes": ("peak RSS", args.max_memory_increase_percent),
        "peak_footprint_bytes": ("peak footprint", args.max_memory_increase_percent),
    }
    if sys.platform.startswith("linux") and shutil.which("time") is None:
        parser.error("Linux benchmarks need GNU time in PATH")
    binaries = {"baseline": args.baseline.resolve(strict=True), "candidate": args.candidate.resolve(strict=True)}
    results = {"platform": platform.platform(), "architecture": platform.machine(),
               "workloads": {}, "binaries": {}, **limits}
    for name, path in binaries.items():
        results["binaries"][name] = {"path": str(path), "bytes": path.stat().st_size,
                                    "version": subprocess.check_output([path, "--version"], text=True).strip()}
    if (results["binaries"]["baseline"]["version"] != results["binaries"]["candidate"]["version"]
            and not args.allow_version_mismatch):
        parser.error("compare binaries from the same release")
    args.results.parent.mkdir(parents=True, exist_ok=True)
    violations = []
    with tempfile.TemporaryDirectory(prefix="kingfisher-release-bench-") as temporary:
        for name, row in compare(Path(temporary), binaries, args.repeats, args.case):
            print(json.dumps({"case": name, "comparison": row["comparison"]}), flush=True)
            results["workloads"][name] = row
            args.results.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
            for metric, (label, limit) in metric_limits.items():
                if limit is not None and metric in row["comparison"]:
                    change = row["comparison"][metric]["paired_change_pct"]
                    if change is not None and change > limit:
                        violations.append(f"{name} {label} {change:+.2f}% (limit {limit:g}%)")
    if violations:
        raise SystemExit(f"Benchmark limits exceeded: {', '.join(violations)}")


if __name__ == "__main__":
    main()
