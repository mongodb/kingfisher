---
title: "Deployment"
description: "Deployment strategies for Kingfisher: self-serve CLI, CI/pre-commit enforcement, centralized scanning, and embedded library."
---

# Deployment Strategies

## Deployment Models

### Self-Serve CLI

[Install the CLI](../getting-started/installation.md) for local triage. To check a working tree
without provider requests or update checks, use the following options.

```bash
kingfisher scan . --git-history none --no-validate --no-update-check --redact --format toon
```

Omit `--git-history none` to include history. See [Usage](../usage/basic-scanning.md) for
remote sources, report formats and validation.

### CI and Pre-Commit

Use a [pre-commit hook](../getting-started/installation.md#pre-commit-hooks) for staged changes.
A CI job can check the commits introduced by a pull request if the checkout
includes both the base ref and the branch history.

```bash
kingfisher scan . --since-commit origin/main --branch HEAD --no-validate \
  --redact --format sarif --output findings.sarif
```

Preserve the report even when the scan exits with findings. See
[exit codes](../usage/basic-scanning.md#exit-codes) and [CI scan scopes](../usage/advanced.md#scanning-in-ci-pipelines).

### Centralized Security Scanning

Run scheduled jobs from a controlled host or container. Inject [provider
credentials](../usage/integrations.md#environment-variables) from a secret manager.
Archive both the findings and [repository audit events](../features/repository-audit.md)
to distinguish clean results from partial scans.

```bash
kingfisher scan github --organization my-org --repo-type all --redact \
  --audit-log repository-events.jsonl --format json --output findings.json
```

This command validates supported findings. Add `--no-validate` for detection
only. Enable [blast-radius mapping](../features/blast-radius.md) only when authorized.

### Embedded Library Usage

Best when you want Kingfisher scanning inside a Rust, Python, or Node.js application or service.

- Use `kingfisher-core` for shared content and location types.
- Use `kingfisher-rules` to load or compile rules.
- Use `kingfisher-scanner` for the embeddable scanning API.
- Install `kingfisher-secret-scanner` and import `kingfisher_sdk` for Python.
- For JavaScript/TypeScript, the `kingfisher-secret-scanner` npm SDK is versioned
  independently of the CLI, Python SDK, and Rust crates. The prepared stable
  release is **1.1.4**. The SDK calls the same Rust crates in process through Node-API.
- For Python services, prewarm the compiled rule cache during image construction
  with the same SDK wheel, rules and confidence used at startup. Give the runtime account ownership
  of both the directory and files; `COPY --chown` supports root builds with a
  non-root service. See the [container prewarming guide](../reference/python-bindings.md#prewarm-a-container-image-for-a-non-root-service).
- Compose local input enumeration and extraction explicitly; detection stays offline,
  while validation and revocation are separate calls.

See the [Rust](../reference/library.md), [Python](../reference/python-bindings.md) and [JavaScript](../reference/javascript-bindings.md) guides.

For a source checkout, follow the canonical
[Node SDK build/test steps](https://github.com/mongodb/kingfisher/blob/main/CONTRIBUTING.md#javascripttypescript-sdk-development).
These build locally without publication. The JavaScript guide above covers supported
platforms, Linux GNU runtime requirements (no musl) and Windows VC++ Redistributables;
the [runnable recipes](https://github.com/mongodb/kingfisher/blob/main/javascript/examples) show composable inputs and redacted reports.

## Operational Guidance

- Start with self-serve or CI deployment before building centralized automation.
- Prefer scoped credentials for integrations and validation.
- Use structured output formats when results are consumed by other systems.
- Treat `--blast-radius`, validation, and revocation as privileged operations and run them only where authorized.
- Keep rules and binaries updated together so documentation, features, and provider coverage stay aligned.
