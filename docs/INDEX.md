# Kingfisher Documentation Index

[← Back to README](../README.md)

Choose a task below or jump to the [automation guidance](#guidance-for-llms-and-automation).

## Start by Goal

| Goal | Documentation |
|---|---|
| Choose a scanner for your workflow | [Scanner selection guide](../docs-site/docs/comparisons/index.md) |
| Compare Kingfisher with Gitleaks | [Kingfisher vs Gitleaks](../docs-site/docs/comparisons/kingfisher-vs-gitleaks.md) |
| Compare Kingfisher with TruffleHog | [Kingfisher vs TruffleHog](../docs-site/docs/comparisons/kingfisher-vs-trufflehog.md) |
| Practice investigating a leaked credential | [Synthetic investigation tutorial](../docs-site/docs/blog/posts/2026-11-23-investigate-a-leaked-credential.md) |
| Install or upgrade Kingfisher | [Installation](INSTALLATION.md) |
| Run a first scan or understand scan output | [Usage](USAGE.md) |
| Redact secrets from files or live log streams offline | [Offline redaction](USAGE.md#offline-text-and-log-stream-redaction-with-kingfisher-redact) |
| Understand why Kingfisher is fast without Vectorscan | [Performance](PERFORMANCE.md) |
| Scan a hosted service or developer platform | [Integrations](INTEGRATIONS.md) |
| Configure project-wide defaults | [Project configuration](CONFIG.md) |
| Follow detection through containment | [Defender workflow](DEFENDER_WORKFLOW.md) |
| Validate credentials and filter by outcome | [Usage: validation](USAGE.md#display-only-secrets-confirmed-active-by-third-party-apis) |
| Map credential identity, permissions, and resources | [Blast radius](BLAST_RADIUS.md) |
| Review and prioritize findings in a browser | [Viewer usage](USAGE.md#report-viewer-local-and-hosted), [hosted guide](https://mongodb.github.io/kingfisher/features/report-viewer/) |
| Revoke a supported credential | [Revocation providers](REVOCATION_PROVIDERS.md) |
| Send alerts to chat or webhook destinations | [Alert webhooks](ALERTS.md) |
| Deploy in CI, pre-commit, or a central service | [Deployment](DEPLOYMENT.md) |
| Tune performance, validation, filtering, or CI behavior | [Advanced configuration](ADVANCED.md) |
| Track accepted findings without hiding new ones | [Baseline management](BASELINE.md) |
| Track changes across saved scans | [Report comparison](USAGE.md#compare-reports) |
| Preserve repository coverage evidence | [Repository audit log](AUDIT_LOG.md) |
| Check built-in rule coverage | [Built-in rules](../docs-site/docs/rules/builtin-rules.md) |
| Write, import, or verify detection rules | [YAML walkthrough](RULES.md#write-and-test-a-detection-rule), [Betterleaks TOML](RULES.md#betterleaks-toml), [troubleshooting](RULES.md#load-and-troubleshoot-a-rule-pack) |
| Ask a coding agent to add a detector | [Copyable prompt and acceptance checks](RULES.md#ask-an-agent-to-add-a-rule) |
| Embed scanning and validation in Rust | [Library API and integration recipes](LIBRARY.md#integration-recipes-for-rust-projects-and-llm-agents) |
| Embed the Python SDK or maintain PyPI distributions | [Python/PyPI](PYPI.md) |
| Embed the JavaScript/TypeScript SDK in Node.js or VS Code | [Node SDK](JAVASCRIPT.md) |
| Run Node SDK teaching examples or integrate from an LLM | [Executable recipe walkthrough](../javascript/examples/README.md) |
| Configure npm trusted publishing and release the Node SDK | [npm publishing setup](PUBLISHING.md#npm-publishing-with-github-actions) |

## Response Workflow

- [Defender workflow](DEFENDER_WORKFLOW.md) — end-to-end detection, validation, notification,
  blast-radius analysis, triage, and revocation.
- [Blast radius](BLAST_RADIUS.md) — provider coverage, evidence fields, safety boundaries, and
  standalone or scan-integrated commands.
- [Revocation providers](REVOCATION_PROVIDERS.md) — supported provider actions and operational
  safeguards.
- [Multi-step revocation](MULTI_STEP_REVOCATION.md) — authoring lookup-then-revoke HTTP flows.
- [Token revocation support](TOKEN_REVOCATION_SUPPORT.md) — how imported detectors connect to
  Kingfisher-specific containment capabilities.
- [Alert webhooks](ALERTS.md) — summary and finding notifications.
- [Repository audit log](AUDIT_LOG.md) — scan coverage, lifecycle events, and evidence semantics.

## Detection and Finding Semantics

- [Rule authoring](RULES.md) — Betterleaks TOML, Kingfisher YAML, regex constraints,
  components, validation, filters, and checksums.
- [Parser-based context verification](CONTEXT_VERIFICATION.md) — how assignment context reduces
  false positives.
- [Source parsing](PARSING.md) — supported languages and parser pipeline.
- [Finding fingerprints](FINGERPRINT.md) — stable identifiers, deduplication, and `--no-dedup`.
- [Baseline management](BASELINE.md) — suppressing accepted findings while detecting new ones.

## Operations and Deployment

- [Installation](INSTALLATION.md) — package managers, binaries, Docker, source builds, hooks, cache,
  and release-attestation verification.
- [Integrations](INTEGRATIONS.md) — authentication and commands for every remote scan target.
- [Project configuration](CONFIG.md) — `kingfisher.yaml` policy and CLI precedence.
- [Advanced configuration](ADVANCED.md) — confidence, validation tuning, CI diffs, performance,
  exclusions, updates, and exit codes.
- [Deployment](DEPLOYMENT.md) — local, CI, centralized, and embedded deployment patterns.

## Development and Project Reference

- [Architecture](ARCHITECTURE.md) — crates, CLI paths, scanner pipeline, validation, and reporters.
- [Performance](PERFORMANCE.md) — how Kingfisher scans Git history, limits memory use and keeps the CLI small.
- [Rust library API](LIBRARY.md) — embedding the scanner and selecting validation features.
- [Python/PyPI](PYPI.md) — Native Python detection, validation, revocation, runnable uv examples, wheels, and publishing.
- [JavaScript/TypeScript](JAVASCRIPT.md) — native Node SDK, typed subpaths,
  runnable examples, VS Code workspace integration, and npm trusted publishing.
- [Benchmarks](COMPARISON.md) — methodology, performance, and network requests.
- [Project background](PROJECT.md) — production use, lineage, evolution, and roadmap.
- [Changelog](../CHANGELOG.md) — release history.
- [Contributing](../CONTRIBUTING.md) — development workflow and contribution expectations.
- [Security policy](../SECURITY.md) — vulnerability reporting.

## Guidance for LLMs and Automation

1. Read the repository [AGENTS.md](../AGENTS.md) before changing code or documentation.
2. Start with `kingfisher scan . --git-history none --no-validate --redact --format toon --no-update-check`
   for a local working tree. Review [exit codes and coverage](USAGE.md#exit-codes).
3. Use structured `validation.outcome` values and finding fingerprints; do not infer state by
   parsing human-readable labels.
4. Treat [USAGE.md](USAGE.md), [CONFIG.md](CONFIG.md), and command `--help` as authoritative for
   CLI behavior. Use [ARCHITECTURE.md](ARCHITECTURE.md) for source routing.
5. For detector work, read the [rule guide](RULES.md) and
   [authoring instructions](../crates/kingfisher-rules/AGENTS.md). Test custom packs offline.
   Generally useful detectors belong upstream in Betterleaks.
6. Live validation, blast-radius mapping, alerts, and revocation can make network requests or cause
   external effects. Follow the authorization and safety guidance in the relevant document.
