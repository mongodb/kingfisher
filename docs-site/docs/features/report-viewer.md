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
| Kingfisher Blast Radius JSON | Mapped identities, permissions and recorded resources. |
| SARIF 2.1.0 | Normalized locations and rules. Kingfisher SARIF can also preserve validation, commands, fingerprints, and blast-radius data. |
| Gitleaks JSON | Imported matches and locations. |
| TruffleHog JSON or JSONL | Imported findings, with verified matches marked active. |

## Synthetic investigation walkthrough

Download the [synthetic report](../viewer/investigation-demo.json) and choose
**Open Report Files** in the [hosted viewer](../viewer/index.html). The report
contains no usable credentials. From a repository checkout, you can open it locally.

```bash
kingfisher view docs/viewer/investigation-demo.json
```

**Overview** shows nine findings, five credentials marked active and five mapped identities.
Choose **Active Credentials** to open the filtered list in **Findings**.

![Overview of the synthetic report with nine findings, five active credentials and five mapped identities](../assets/screenshots/triager-overview.jpg)

1. Open **AWS build credential**. Review **Location & Git Context** and **Validation Evidence**.
2. Under **Linked Blast Radius**, choose **Open in Blast Radius**. Select **AWS** in **Cards**.
3. Expand **Authorization evidence & probes**. The report records an accepted `ListBuckets`
   request and a conditional path to the `example-demo-release` role.
4. Choose **Flow Map** to see the AWS identity linked to four resources. Return to **Cards**
   and choose **View Finding** to revisit the source location.

![Walkthrough of the AWS identity card, authorization evidence and Flow Map](../assets/screenshots/investigation-walkthrough.gif)

For still images, see the [AWS card and evidence](../assets/screenshots/blast-radius-investigation.jpg)
and [Flow Map](../assets/screenshots/blast-radius-map.jpg).

## Triage a report

- In **Findings**, press `/` to search rules, paths, repositories, authors or commits.
  Use **More Filters & Query Builder** to combine conditions. **Save View** stores
  the current filters in your browser.
- Use **Group by** to organize findings by secret, rule, repository or author.
  **Table** shows individual rows. The viewer collapses duplicate records while
  keeping distinct locations and [comparison IDs](../usage/basic-scanning.md#compare-reports).
- Open a finding and set a **Triage Decision** for its secret group. You can also
  select rows and mark them **Triaged**, **Resolved** or **False Positive**.
  Decisions and notes are stored in your browser.
- Check **Coverage** for repository fetch or scan failures when the report includes
  audit data.

In **Export**, choose **Scope: Filtered findings** to limit the findings in a CSV
or JSON download. CSV includes triage status, notes and fingerprints. JSON can still
include the full `access_map`, audit data and original secret values. Review exports
before sharing them.

## Using the local viewer via the `kingfisher` CLI

With report paths, the CLI starts a server at `127.0.0.1:7890` and opens the
browser automatically. With no paths, open the printed URL and choose files
in the browser. Stop the server with Ctrl+C.

```bash
# Open a saved scan
kingfisher view kingfisher.json

# Merge compatible files from multiple tools
kingfisher view kingfisher.json kingfisher.sarif gitleaks.json trufflehog.jsonl

# Load .json, .jsonl, .ndjson and .sarif files in a directory, without recursion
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

Drag reports into the [hosted viewer](../viewer/index.html) or choose **Open Report Files**.
Use **+ Add** in the **Reports** sidebar to combine more files. **Clear** removes the
loaded reports. Try the
[sample scan](../viewer/sample-report.json) or
[synthetic investigation](../viewer/investigation-demo.json) first.

## Caveats for imported SARIF / Gitleaks / TruffleHog reports

Generic imports lack native Kingfisher commands and blast-radius evidence.
When you load a matching Kingfisher report, the viewer can enrich imported
findings. Use **More Filters & Query Builder** → **Enriched imports** to review
those matches. Check the source location before acting on a match.
To collect additional evidence, scan the original source with Kingfisher and
enable `--blast-radius` only if authorized.

Kingfisher is independent of the Gitleaks and TruffleHog projects. Their
trademarks belong to their respective owners.
