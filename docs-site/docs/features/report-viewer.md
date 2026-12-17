---
title: "Report Viewer & Triager (Kingfisher, SARIF, Gitleaks, TruffleHog)"
description: "Triage Kingfisher, SARIF, Gitleaks, and TruffleHog findings in one browser-based viewer. Use the bundled local viewer via `kingfisher view` or the hosted static viewer on GitHub Pages."
---

# Report Viewer & Triager

Open an existing report with `kingfisher view ./report.json` or choose a file
in the [hosted viewer](../viewer/index.html). Both render reports in your
browser. The hosted viewer reads selected files locally. The CLI serves its
input reports from a local HTTP server.

| Input | What the viewer can show |
| --- | --- |
| Kingfisher JSON or JSONL | Findings, validation outcomes, and available `access_map` evidence. |
| Kingfisher `diff` JSON | Changes between saved scans, including new and reintroduced findings. |
| SARIF 2.1.0 | Normalized locations and rules. Kingfisher SARIF can also preserve validation, commands, fingerprints, and blast-radius data. |
| Gitleaks JSON | Imported matches and locations. |
| TruffleHog JSON or JSONL | Imported findings, with verified matches marked active. |

## Triage a report

- In **Findings**, filter by rule, repository, file, or validation state. Imported
  unverified matches have no confirmed validation result.
- By default, repeated fingerprints collapse within each source tool. Disable
  deduplication to inspect each occurrence in the input. Distinct
  [comparison IDs](../usage/basic-scanning.md#compare-reports) keep separate rows.
- In **Blast Radius**, inspect available identity and policy evidence, then
  switch to the map to trace recorded resources. This requires a report with
  mapping data.
- Export filtered findings for review. JSON includes linked evidence in a
  `blast_radius` array, and CSV uses a quoted `blast_radius` column. Check
  exports for sensitive values and metadata before sharing them.

## Synthetic investigation walkthrough

Inspect permission evidence and trace an identity to recorded resources. These are actual viewer
screens populated by the bundled synthetic report; the animation is a sequence of screens,
not a live scan or proof of access to real accounts.

![Kingfisher viewer walkthrough: inspect authorization evidence and trace identities to resources](../assets/screenshots/investigation-walkthrough.gif)

For still images, see the [AWS capability assessment](../assets/screenshots/blast-radius-investigation.jpg)
and [resource map](../assets/screenshots/blast-radius-map.jpg).

From the repository root, open the same data locally.

```bash
kingfisher view docs/viewer/investigation-demo.json
```

Or [open the hosted viewer](../viewer/index.html) and load the
[synthetic report](../viewer/investigation-demo.json). It contains no usable credentials.

## Using the local viewer via the `kingfisher` CLI

With report paths, the CLI starts a server at `127.0.0.1:7890` and opens the
browser automatically. With no paths, open the printed URL and choose files
in the browser. Stop the server with Ctrl+C.

```bash
# Open a saved scan
kingfisher view kingfisher.json

# Merge compatible files from multiple tools
kingfisher view kingfisher.json kingfisher.sarif gitleaks.json trufflehog.jsonl

# Load .json, .jsonl and .sarif files in a directory, without recursion
kingfisher view ./reports/ --port 7891

# Scan local content and view the results without live credential checks
kingfisher scan ./repo --no-validate --redact --view-report
```

Keep the default loopback address for private reports. Binding to all
interfaces with `--address 0.0.0.0` or `scan --view-report-address 0.0.0.0`
can expose the report to anyone who can reach the server. The server has no
authentication.

For an authorized [blast-radius investigation](blast-radius.md), add
`--view-report` to inspect the result without saving a report file. Both of
these examples contact the provider.

```bash
# Supply the secret through standard input
kingfisher blast-radius --rule betterleaks.github-pat - --view-report

# Read an existing credential file
kingfisher blast-radius github ./github.token --view-report
```

## Using the hosted viewer

Drag reports into the [hosted viewer](../viewer/index.html) or use the file
picker. You can add reports to an existing session. Try the
[sample scan](../viewer/sample-report.json) or
[synthetic investigation](../viewer/investigation-demo.json) first.

## Caveats for imported SARIF / Gitleaks / TruffleHog reports

Generic imports lack the native evidence needed for command shortcuts and
blast-radius links. The viewer uses native fingerprints when present and
otherwise derives them from available rule, location, and snippet data.
To collect additional evidence, scan the original source with Kingfisher and
enable `--blast-radius` only if authorized.

Kingfisher is independent of the Gitleaks and TruffleHog projects. Their
trademarks belong to their respective owners.
