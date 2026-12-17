---
title: "LLM & Agent Integration"
description: "Use Kingfisher with LLMs and AI agents. Scan prompts and working trees offline, interpret results, and give an agent a custom-rule task."
---

# LLM & Agent Integration

To check a working tree before passing results to an agent, scan locally and
redact captured values. Review paths and metadata before sharing the report.

```bash
kingfisher scan . --git-history none --no-validate --no-update-check --redact --format toon
```

CLI scans normally include Git history and validate supported credentials with
providers. The command above skips both and disables update checks. The
[synthetic investigation tutorial](../blog/posts/2026-11-23-investigate-a-leaked-credential.md)
walks through detection and triage without live credentials.

## Ask an agent to add a rule

Use the [copyable prompt](../rules/overview.md#ask-an-agent-to-add-a-rule)
in a checkout of Kingfisher. Include the token format, where it appears and
synthetic examples of values to accept and reject. Ask for a separate rule file,
its loaded ID, an offline test and the scan command. Review the agent's results
against the [YAML and TOML walkthrough](../rules/overview.md#write-and-test-a-detection-rule).

## Inspect a prompt before forwarding it

```bash
kingfisher scan - --no-validate --no-update-check --redact --format toon < prompt.txt
```

`--redact` changes the report only. Your application must block or sanitize
the original prompt before sending it elsewhere. Treat a scan failure or
timeout as an unchecked prompt. A clean scan means the enabled detectors
found no reportable matches. It cannot guarantee the absence of secret data.

## Choose an output format

Use `--format toon` for compact rows, `--format json` to parse a complete
report, or `--format jsonl` to process records line by line. Use
`validation_outcome` in TOON or `finding.validation.outcome` in a JSON finding.
A match with `not_attempted` has no validation result. The
[output guide](../usage/basic-scanning.md#display-only-secrets-confirmed-active-by-third-party-apis)
covers other outcomes and formats.

## Scope a scan in CI

```bash
# Staged changes only
kingfisher scan . --staged --no-validate --no-update-check --redact --format toon

# Commits reachable from HEAD but not from origin/main
kingfisher scan . --branch HEAD --since-commit origin/main \
  --no-validate --no-update-check --redact --format json

# Local files modified after TASK_START, an RFC 3339 timestamp or Unix seconds
kingfisher scan ./worktree --git-history none --modified-after "$TASK_START" \
  --no-validate --no-update-check --redact --format toon
```

Scan exit `0` means no visible findings after filtering, `200` means findings,
and `205` means at least one visible verified-active credential. The examples
above disable validation, so they should never return `205`. Check the
[other exit codes](../usage/basic-scanning.md#exit-codes) and [coverage evidence](repository-audit.md)
before marking a job successful.

## Embedding in Rust Applications

Inside a function returning `anyhow::Result`, compile once and reuse the scanner.

```rust
use std::sync::Arc;
use kingfisher_rules::{defaults::get_builtin_rules, RulesDatabase};
use kingfisher_scanner::{Scanner, ScannerConfig};

// Compile once and reuse this scanner for each supplied prompt.
let rules = get_builtin_rules(None)?;
let database = Arc::new(RulesDatabase::from_rule_collection(rules)?);
let scanner = Scanner::with_config(database, ScannerConfig {
    redact_secrets: true,
    ..Default::default()
});
// A scan failure must not be treated as a clean prompt.
let findings = scanner.scan_bytes(b"your supplied prompt")?;
```

See the [Rust integration recipes](../reference/library.md#integration-recipes-for-rust-projects-and-llm-agents) for complete applications.

## Python Integration

Install the native SDK into your application environment:

```bash
uv add kingfisher-secret-scanner
```

Compile once, then scan supplied prompts before forwarding them to another service:

```python
from kingfisher_sdk import Scanner

scanner = Scanner()  # Native detection is offline; reuse across requests.
user_prompt = "your supplied prompt"
findings = scanner.scan(user_prompt, timeout=5)
# Apply your application's block/redact policy before sending user_prompt.
# Serialization redacts secrets and captures; it does not change user_prompt.
report = [finding.to_dict() for finding in findings if finding.visible]
```

Scan errors and timeouts propagate; handle them explicitly instead of forwarding
an unchecked prompt. Input enumeration, extraction, live validation and revocation
are separate operations. See the [Python SDK guide](../reference/python-bindings.md)
and its commented examples for composition, limits and provenance.

## Node.js and TypeScript

The [Node SDK](../reference/javascript-bindings.md) runs the same engine in
process. Start with the [custom-rule example](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/custom-rules.mjs)
or the [recipe guide](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/README.md)
for project and Git scans.
