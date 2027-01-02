#!/usr/bin/env python3
"""Measure offline log redaction, checking every output byte outside the timed run."""

import argparse
import os
from pathlib import Path
import random
import statistics
import string
import subprocess
import tempfile
from threading import Timer
import time

from release_binary import measured_run


MIB = 1 << 20
TOKEN = b"ghp_" + b"aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cD0fG3iJ6"


def log_block(every):
    """One MiB of synthetic access logs with a known redaction frequency."""
    block = bytearray()
    for i in range(8192):
        line = (f"2026-01-01T00:00:{i % 60:02}Z INFO worker={i % 16:02} "
                f"GET /orders/{i:06} status=200 latency_ms={i % 97:02}").encode()
        if every and i % every == 0:
            line += b" token=" + TOKEN
        else:
            line += b" source=web region=us-east response_bytes=310"
        block.extend(line.ljust(127) + b"\n")
    if len(block) != MIB:
        raise ValueError("fixture no longer fits one MiB")
    return block


def stream_command(binary, config):
    command = [binary, "redact"]
    if config is not None:
        command.extend(("--config", config, "--stream"))
    return command


def write_log(writer, block, mib, vary_tokens):
    """Generate inputs outside the timed process, using fixed-size blocks."""
    parts = block.split(TOKEN) if vary_tokens else (block,)
    rng = random.Random(811)
    for _ in range(mib):
        writer.write(parts[0])
        for part in parts[1:]:
            suffix = "".join(rng.choices(string.ascii_letters + string.digits, k=36))
            writer.write(b"ghp_" + suffix.encode("ascii"))
            writer.write(part)


def latency(binary, config, line, repeats):
    """Keep stdin open and wait for each redacted line before writing again."""
    command = stream_command(binary, config)
    expected = line.replace(TOKEN, b"[REDACTED]")
    first, warm = [], []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            # A stalled pipeline should fail the benchmark even on platforms
            # where select() cannot monitor a subprocess pipe.
            timeout = Timer(30, child.kill)
            timeout.start()
            try:
                for i in range(201):
                    if i:
                        start = time.perf_counter_ns()
                    child.stdin.write(line)
                    child.stdin.flush()
                    result = child.stdout.readline()
                    elapsed = (time.perf_counter_ns() - start) / 1000
                    if result != expected:
                        raise RuntimeError(f"missing or incorrect output at line {i + 1}")
                    (warm if i else first).append(elapsed)
                child.stdin.close()
                if child.stdout.read(1) or child.wait():
                    raise RuntimeError("unexpected output or failure at EOF")
            finally:
                timeout.cancel()
    print("runs,median_first_ms,warm_p50_us,warm_p95_us")
    print(f"{repeats},{statistics.median(first) / 1000:.2f},{statistics.median(warm):.2f},"
          f"{statistics.quantiles(warm, n=100)[94]:.2f}")


def measure(binary, source, output, mode, config=None):
    command = stream_command(binary, config)
    if mode == "file":
        return measured_run([*command, source, "--output", output],
                            os.environ, success=(0,))
    if mode == "resilient":
        command.append("--resilient")
    with source.open("rb") as reader, output.open("xb") as writer:
        return measured_run(command, os.environ, pipe_from=reader, stdout=writer, success=(0,))


def check_output(output, expected, blocks):
    with output.open("rb") as reader:
        for index in range(blocks):
            if reader.read(len(expected)) != expected:
                raise RuntimeError(f"redacted output differs in block {index}")
        if reader.read(1):
            raise RuntimeError("unexpected trailing output")
    output.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--config", type=Path, help="test a redaction policy with the default replacement")
    parser.add_argument("--mib", type=int, default=64, help="input size in MiB")
    parser.add_argument("--every", type=int, default=128, help="mask one in N lines per block (0 for clean)")
    parser.add_argument("--vary-tokens", action="store_true",
                        help="generate a fresh deterministic synthetic token at each occurrence")
    parser.add_argument("--repeats", type=int, default=3)
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--mode", choices=("pipe", "resilient", "file"), action="append")
    workload.add_argument("--latency", action="store_true", help="time individual live pipe round trips")
    args = parser.parse_args()
    if min(args.mib, args.repeats) < 1 or not 0 <= args.every <= 8192:
        parser.error("size and repeats must be positive and --every must be in 0..8192")
    if args.vary_tokens and (args.latency or not args.every):
        parser.error("--vary-tokens requires a throughput run with at least one token")
    binary = args.binary.resolve()
    print(subprocess.check_output([binary, "--version"], text=True).strip(), flush=True)
    block = log_block(args.every)
    if args.latency:
        latency(binary, args.config, block[:128], args.repeats)
        return
    expected = block.replace(TOKEN, b"[REDACTED]")
    with tempfile.TemporaryDirectory(prefix="kingfisher-redact-") as temp:
        source, output = Path(temp) / "input.log", Path(temp) / "output.log"
        with source.open("wb") as writer:
            write_log(writer, block, args.mib, args.vary_tokens)
        print("mode,MiB,redactions,repeats,median_s,MiB/s,max_RSS_MiB", flush=True)
        for mode in args.mode or ("pipe", "resilient", "file"):
            runs = []
            for _ in range(args.repeats):
                runs.append(measure(binary, source, output, mode, args.config))
                check_output(output, expected, args.mib)
            seconds = statistics.median(run["wall_seconds"] for run in runs)
            peak = max(run["peak_rss_bytes"] for run in runs)
            print(f"{mode},{args.mib},{block.count(TOKEN) * args.mib},{args.repeats},"
                  f"{seconds:.4f},{args.mib / seconds:.2f},{peak / MIB:.2f}", flush=True)


if __name__ == "__main__":
    main()
