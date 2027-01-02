"""Reuse a scanner and verify compatibility with legacy cache options.

Checkout: uv run --no-sync python python/examples/rule_cache.py --cache-dir rule-cache
Opt out:  uv run --no-sync python python/examples/rule_cache.py --no-cache
Guide: https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#reuse-the-compiled-rule-cache
"""
import argparse
from pathlib import Path

from kingfisher_sdk import Rules, Scanner


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--no-cache", action="store_true")
    args = parser.parse_args()
    # Existing callers can keep cache options. Rule compilation stays in memory
    # even if the configured directory is read-only or contains older caches.
    rules = Rules(confidence="medium", cache=not args.no_cache, cache_dir=args.cache_dir)
    print("cache_status:", rules.cache_status)
    if rules.cache_status != "bypassed":
        parser.error(f"expected in-memory compilation, got {rules.cache_status!r}")
    scanner = Scanner(rules)
    print(f"Loaded {len(rules)} rules")
    # Reuse this scanner across requests. Detection stays offline.
    for text in ["ordinary application configuration", 'pscale ID "abcdefghijkl"']:
        for finding in scanner.scan(text):
            if finding.visible:
                print(finding.to_dict())  # Redacted by default.


if __name__ == "__main__":
    main()
