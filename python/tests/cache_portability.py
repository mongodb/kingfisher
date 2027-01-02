"""Exchange synthetic scan results across wheels and verify legacy cache bypass.

Run with an installed SDK: python cache_portability.py seed|check DIRECTORY.
Use a fresh directory for seed. Copy it to each consumer before running check.
"""
import argparse
import json
from pathlib import Path

from kingfisher_sdk import Rules, Scanner


LEGACY_ENTRY = b"KFRULEDB legacy fixture, never load or overwrite"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["seed", "check"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    demo = Path(__file__).resolve().parents[1] / "examples" / "demo.yml"
    for name in ("demo", "builtins"):
        cache = args.directory / name
        legacy = cache / "legacy.vscdb"
        snapshot = args.directory / f"{name}.json"
        if args.mode == "seed":
            cache.mkdir(parents=True)
            with legacy.open("xb") as stream:
                stream.write(LEGACY_ENTRY)
        assert legacy.read_bytes() == LEGACY_ENTRY, f"invalid source fixture: {legacy}"
        modified = legacy.stat().st_mtime_ns

        def load():
            if name == "demo":
                return Rules([demo], builtins=False, cache_dir=cache)
            return Rules(confidence="medium", cache_dir=cache)

        token = "demo_abcd1234efgh5678" if name == "demo" else 'pscale ID "abcdefghijkl"'
        expected = ["acme.python-demo", token] if name == "demo" else [
            "betterleaks.planetscale-id", "abcdefghijkl",
        ]

        def results():
            rules = load()
            assert rules.cache_status == "bypassed", (name, rules.cache_status)
            findings = sorted([f.rule_id, f.secret] for f in Scanner(rules).scan(token))
            assert expected in findings, (name, findings)
            assert list(cache.iterdir()) == [legacy], f"unexpected cache files: {cache}"
            assert legacy.stat().st_mtime_ns == modified and legacy.read_bytes() == LEGACY_ENTRY
            return {
                "metadata": sorted(rules.metadata(), key=lambda item: item["id"]),
                "findings": findings,
            }

        local = results()
        if args.mode == "seed":
            with snapshot.open("x", encoding="utf-8") as stream:
                json.dump(local, stream)
        else:
            assert json.loads(snapshot.read_text(encoding="utf-8")) == local, snapshot
            assert results() == local, f"inconsistent in-memory reload: {cache}"
        print(f"{name} {args.mode} passed with disk caching bypassed", flush=True)


if __name__ == "__main__":
    main()
