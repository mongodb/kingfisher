"""Score candidate providers and compare rule IDs with metadata-only catalog snapshots."""

import argparse
import csv
import json
import os
from pathlib import Path
import re
import subprocess


PACK = Path(__file__).resolve().parent
WEIGHTS = {"blast": 30, "leak": 25, "growth": 20, "precision": 15, "validation": 10}
COMPARATORS = {
    "Betterleaks (pin)": "betterleaks_v2.0.0-rc.17",
    "Titus": "titus",
    "GitHub": "github_secret_scanning",
}


def rule_name(rule_id):
    """Strip a rule-source namespace and punctuation without interpreting the pattern."""
    first, separator, rest = rule_id.partition(".")
    if separator and first in {"betterleaks", "custom", "kingfisher", "veles"}:
        rule_id = rest.removeprefix("mongodb.").removeprefix("secrets/")
    return re.sub(r"[^a-z0-9]", "", rule_id.lower())


def matching(ids, aliases):
    return sorted(id_ for id_ in ids if rule_name(id_).startswith(aliases))


def priority(row):
    ratings = {key: int(row[key]) for key in WEIGHTS}
    if not all(0 <= value <= 5 for value in ratings.values()):
        raise ValueError(f"{row['provider']} must have ratings between 0 and 5")
    return sum(value * WEIGHTS[key] for key, value in ratings.items()) / 5


def load_rules(binary):
    result = subprocess.run(
        [binary, "rules", "list", "--show-validation", "--format", "json", "--no-update-check"],
        text=True, capture_output=True, check=True,
    )
    return {rule["id"]: rule for rule in json.loads(result.stdout) if rule.get("visible", True)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--kingfisher",
        default=os.environ.get("KINGFISHER_BIN", str(
            PACK.parents[1] / "target" / "debug" / ("kingfisher.exe" if os.name == "nt" else "kingfisher")
        )),
    )
    parser.add_argument("--priorities", type=Path, default=PACK / "coverage-priorities.tsv")
    parser.add_argument("--compare", action="store_true", help="Include dated comparator evidence counts")
    parser.add_argument(
        "--catalog", action="append", default=[], metavar="LABEL=PATH",
        help="Compare a JSON array of public rule IDs or detector names",
    )
    parser.add_argument(
        "--unvalidated", action="store_true",
        help="Also list all visible loaded rules with no configured validator",
    )
    args = parser.parse_args()
    catalogs = {}
    for entry in args.catalog:
        label, equals, filename = entry.partition("=")
        if not equals or not label or not filename:
            parser.error("--catalog requires LABEL=PATH")
        ids = json.loads(Path(filename).read_text(encoding="utf-8"))
        if not isinstance(ids, list) or not all(isinstance(id_, str) for id_ in ids):
            parser.error(f"{filename} must contain a JSON array of rule IDs")
        catalogs[label] = ids

    snapshot = {}
    if args.compare:
        comparison_file = PACK / "coverage-comparison.json"
        snapshot = json.loads(comparison_file.read_text(encoding="utf-8"))["providers"]
    rules = load_rules(args.kingfisher)
    with args.priorities.open(newline="", encoding="utf-8") as handle:
        candidates = sorted(csv.DictReader(handle, delimiter="\t"), key=lambda row: (-priority(row), row["provider"]))
    snapshot_labels = list(COMPARATORS) if args.compare else []
    labels = ["Provider", "Score / 100", "Detected rule IDs", "Configured validation", *snapshot_labels, *catalogs]
    print("| " + " | ".join(labels) + " |")
    print("| " + " | ".join("---" for _ in labels) + " |")
    for row in candidates:
        aliases = tuple(rule_name(alias) for alias in row["aliases"].split(","))
        matches = matching(rules, aliases)
        checked = [id_ for id_ in matches if rules[id_].get("validation")]
        entries = snapshot.get(row["provider"], {})
        snapshot_counts = [str(len(entries.get(COMPARATORS[label], []))) for label in snapshot_labels]
        comparison = [", ".join(matching(ids, aliases)) or "—" for ids in catalogs.values()]
        fields = [row["provider"], f"{priority(row):g}", ", ".join(matches) or "—",
                  f"{len(checked)}/{len(matches)}", *snapshot_counts, *comparison]
        print("| " + " | ".join(fields) + " |")
    if args.unvalidated:
        print("\nVisible rules with no configured validator:")
        for id_ in sorted(rules):
            if not rules[id_].get("validation"):
                print(id_)


if __name__ == "__main__":
    main()
