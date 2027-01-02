---
title: "Documentation Index"
description: "Task-oriented map of Kingfisher documentation for users, operators, LLM agents, rule authors, and library developers."
---

# Kingfisher Documentation Index

Choose a task below or jump to the [automation guidance](#guidance-for-llms-and-automation).

## Start by Goal

| Goal | Documentation |
|---|---|
| Choose a scanner for your workflow | [Scanner selection guide](../comparisons/index.md) |
| Compare Kingfisher with Gitleaks | [Kingfisher vs Gitleaks](../comparisons/kingfisher-vs-gitleaks.md) |
| Compare Kingfisher with TruffleHog | [Kingfisher vs TruffleHog](../comparisons/kingfisher-vs-trufflehog.md) |
| Practice investigating a leaked credential | [Synthetic investigation tutorial](../blog/posts/2026-11-23-investigate-a-leaked-credential.md) |
| Install or upgrade Kingfisher | [Installation](../getting-started/installation.md) |
| Run a first scan or understand scan output | [Usage](../usage/basic-scanning.md) |
| Redact secrets from files or live log streams offline | [Offline redaction](../usage/basic-scanning.md#offline-text-and-log-stream-redaction-with-kingfisher-redact) |
| Understand why Kingfisher is fast without Vectorscan | [Performance](../reference/performance.md) |
| Scan a hosted service or developer platform | [Integrations](../usage/integrations.md) |
| Configure project-wide defaults | [Project configuration](../usage/configuration.md) |
| Follow detection through containment | [Defender workflow](../usage/defender-workflow.md) |
| Validate credentials and filter by outcome | [Usage: validation](../usage/basic-scanning.md#display-only-secrets-confirmed-active-by-third-party-apis) |
| Map credential identity, permissions, and resources | [Blast radius](../features/blast-radius.md) |
| Review and prioritize findings in a browser | [Viewer usage](../usage/basic-scanning.md#report-viewer-local-and-hosted), [hosted guide](https://mongodb.github.io/kingfisher/features/report-viewer/) |
| Revoke a supported credential | [Revocation providers](../features/revocation.md) |
| Send alerts to chat or webhook destinations | [Alert webhooks](../usage/alerts.md) |
| Deploy in CI, pre-commit, or a central service | [Deployment](../usage/deployment.md) |
| Tune performance, validation, filtering, or CI behavior | [Advanced configuration](../usage/advanced.md) |
| Track accepted findings without hiding new ones | [Baseline management](../usage/baseline.md) |
| Track changes across saved scans | [Report comparison](../usage/basic-scanning.md#compare-reports) |
| Preserve repository coverage evidence | [Repository audit log](../features/repository-audit.md) |
| Check built-in rule coverage | [Built-in rules](../rules/builtin-rules.md) |
| Write, import, or verify detection rules | [YAML walkthrough](../rules/overview.md#write-and-test-a-detection-rule), [Betterleaks TOML](../rules/overview.md#betterleaks-toml), [troubleshooting](../rules/overview.md#load-and-troubleshoot-a-rule-pack) |
| Ask a coding agent to add a detector | [Copyable prompt and acceptance checks](../rules/overview.md#ask-an-agent-to-add-a-rule) |
| Embed scanning and validation in Rust | [Library API and integration recipes](../reference/library.md#integration-recipes-for-rust-projects-and-llm-agents) |
| Embed the Python SDK or maintain PyPI distributions | [Python/PyPI](../reference/python-bindings.md) |
| Embed the JavaScript/TypeScript SDK in Node.js or VS Code | [Node SDK](../reference/javascript-bindings.md) |
| Run Node SDK teaching examples or integrate from an LLM | [Executable recipe walkthrough](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/README.md) |
| Configure npm trusted publishing and release the Node SDK | [npm publishing setup](https://github.com/mongodb/kingfisher/blob/main/docs/PUBLISHING.md#npm-publishing-with-github-actions) |

## Response Workflow

- [Defender workflow](../usage/defender-workflow.md) — end-to-end detection, validation, notification,
  blast-radius analysis, triage, and revocation.
- [Blast radius](../features/blast-radius.md) — provider coverage, evidence fields, safety boundaries, and
  standalone or scan-integrated commands.
- [Revocation providers](../features/revocation.md) — supported provider actions and operational
  safeguards.
- [Multi-step revocation](../features/multi-step-revocation.md) — authoring lookup-then-revoke HTTP flows.
- [Token revocation support](../features/token-revocation-support.md) — how imported detectors connect to
  Kingfisher-specific containment capabilities.
- [Alert webhooks](../usage/alerts.md) — summary and finding notifications.
- [Repository audit log](../features/repository-audit.md) — scan coverage, lifecycle events, and evidence semantics.

## Detection and Finding Semantics

- [Rule authoring](../rules/overview.md) — Betterleaks TOML, Kingfisher YAML, regex constraints,
  components, validation, filters, and checksums.
- [Parser-based context verification](../features/context-verification.md) — how assignment context reduces
  false positives.
- [Source parsing](../features/parsing.md) — supported languages and parser pipeline.
- [Finding fingerprints](../features/fingerprints.md) — stable identifiers, deduplication, and `--no-dedup`.
- [Baseline management](../usage/baseline.md) — suppressing accepted findings while detecting new ones.

## Operations and Deployment

- [Installation](../getting-started/installation.md) — package managers, binaries, Docker, source builds, hooks, cache,
  and release-attestation verification.
- [Integrations](../usage/integrations.md) — authentication and commands for every remote scan target.
- [Project configuration](../usage/configuration.md) — `kingfisher.yaml` policy and CLI precedence.
- [Advanced configuration](../usage/advanced.md) — confidence, validation tuning, CI diffs, performance,
  exclusions, updates, and exit codes.
- [Deployment](../usage/deployment.md) — local, CI, centralized, and embedded deployment patterns.

## Development and Project Reference

- [Architecture](../reference/architecture.md) — crates, CLI paths, scanner pipeline, validation, and reporters.
- [Performance](../reference/performance.md) — how Kingfisher scans Git history, limits memory use and keeps the CLI small.
- [Rust library API](../reference/library.md) — embedding the scanner and selecting validation features.
- [Python/PyPI](../reference/python-bindings.md) — Native Python detection, validation, revocation, runnable uv examples, wheels, and publishing.
- [JavaScript/TypeScript](../reference/javascript-bindings.md) — native Node SDK, typed subpaths,
  runnable examples, VS Code workspace integration, and npm trusted publishing.
- [Benchmarks](../reference/comparison.md) — methodology, performance, and network requests.
- [Project background](../reference/project.md) — production use, lineage, evolution, and roadmap.
- [Changelog](../changelog.md) — release history.
- [Contributing](https://github.com/mongodb/kingfisher/blob/main/CONTRIBUTING.md) — development workflow and contribution expectations.
- [Security policy](https://github.com/mongodb/kingfisher/blob/main/SECURITY.md) — vulnerability reporting.

## Guidance for LLMs and Automation

1. Read the repository [AGENTS.md](https://github.com/mongodb/kingfisher/blob/main/AGENTS.md) before changing code or documentation.
2. Start with `kingfisher scan . --git-history none --no-validate --redact --format toon --no-update-check`
   for a local working tree. Review [exit codes and coverage](../usage/basic-scanning.md#exit-codes).
3. Use structured `validation.outcome` values and finding fingerprints; do not infer state by
   parsing human-readable labels.
4. Treat [USAGE.md](../usage/basic-scanning.md), [CONFIG.md](../usage/configuration.md), and command `--help` as authoritative for
   CLI behavior. Use [ARCHITECTURE.md](../reference/architecture.md) for source routing.
5. For detector work, read the [rule guide](../rules/overview.md) and
   [authoring instructions](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/AGENTS.md). Test custom packs offline.
   Generally useful detectors belong upstream in Betterleaks.
6. Live validation, blast-radius mapping, alerts, and revocation can make network requests or cause
   external effects. Follow the authorization and safety guidance in the relevant document.
