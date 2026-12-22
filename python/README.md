# Kingfisher Secret Scanner for Python

Fast secret detection, credential validation and revocation for Python, powered
by [Kingfisher's Rust libraries](https://github.com/mongodb/kingfisher).
Native, in-process execution; no CLI subprocess required. Requires CPython 3.10+.

**No Git executable required.** The SDK reads local Git history and staged changes
directly from the repository.

## Install

```bash
uv add kingfisher-secret-scanner
```

The **PyPI distribution** is `kingfisher-secret-scanner`; the **Python import** is
`kingfisher_sdk`. It coexists with the separately distributed `kingfisher-bin` CLI.
The prepared SDK version is **1.7.5**, with third-party notices scoped to the Python SDK.
The SDK version is independent of the CLI and Rust library versions.

Maintainers release SDK versions through the shared `release.yml` workflow.
The [publishing guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#github-actions-and-pypi-publishing)
covers automatic publication from upstream `main`, manual dispatch, testing
and recovery. Standalone `python-sdk.yml` runs only build and test.

CLI and low-level Rust validation responses can include
[allowlisted identity metadata](https://github.com/mongodb/kingfisher/blob/main/docs/RULES.md#validation-response-identity-metadata)
without extra provider requests. Python `ValidationResult` representations and
serialization still omit provider responses and private validation evidence;
use the explicit analysis API when you need identity or permission details.

## Scan offline

```python
from kingfisher_sdk import Scanner

scanner = Scanner()  # Compile the bundled rules once and reuse the scanner.
for finding in scanner.scan_file("application.conf"):
    if finding.visible:
        print(finding.to_dict())  # Secrets and captures are redacted by default.
```

## Inspect rules, regexes and configured actions

Load a custom file or directory with `Rules(["company.yml"], builtins=False)`.
YAML IDs stay unchanged. Betterleaks TOML IDs gain a `custom.` prefix. Omit
`builtins=False` to add your rules to the bundled catalog. See the
[offline example](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#custom-rule-requirements-and-component-validation).

```python
import json
from kingfisher_sdk import Rules

rules = Rules(confidence="low")  # Include the complete bundled catalog.
print([r["id"] for r in rules.metadata() if r["revocation"]])
detail = rules.detail("betterleaks.aws-access-token")  # Exact loaded rule ID.
print(detail["pattern"])
print(detail["detection_regex"])  # Compiled confirmation regex, comments removed.
print(json.dumps(detail["validation"], indent=2))
print(json.dumps(detail["revocation"], indent=2))
```

`detail()` also includes entropy, path/candidate filters, capture selection,
dependencies, examples and references. It returns a copy; edits do not change
scanning. Absent actions are `None`. HTTP/gRPC configurations show requests and
matchers; Betterleaks logic is a serialized expression tree. Typed/raw handlers
identify Rust implementations rather than exposing their source code. Inspection
makes no provider requests and does not execute revocation. Literal OAuth2 usernames,
passwords and client secrets are redacted; their `*_env` names remain visible without
resolving environment variables. Other custom rule literals are returned as configured.
Inspection never changes the credentials used by later explicit validation.

The [rule example](https://github.com/mongodb/kingfisher/blob/main/python/examples/rules.py)
supports catalog capability filters and detailed field selection:

```bash
uv run --no-sync python python/examples/rules.py --with-revocation
uv run --no-sync python python/examples/rules.py betterleaks.aws-access-token --field pattern --field validation --field revocation
```

## Filter findings and choose inputs

The shared built-in catalog includes `betterleaks.generic-api-key` at static low confidence.
Default `Rules()` and `Scanner()` use minimum medium confidence, excluding it before native
compilation, as does the default CLI.
Opt in with `Rules(confidence="low")` and pass those rules to `Scanner(rules)`.
`betterleaks.generic-credential-uri` stays medium; `generic-password` and `generic-username`
remain excluded from the catalog. Generic rules are not all low confidence.

All rules use configured confidence only; filters cannot upgrade or downgrade findings,
and there are no runtime confidence variants. Custom YAML/TOML files still load without
edits: legacy one-string `setConfidence(...)` and `filter.setConfidence(...)` calls are
inert value passthroughs. Rejection filters and credential-association helpers remain active.

`Rules()` and the default `Scanner()` reuse the CLI's compiled Vectorscan rule
cache. Use `Rules(cache_dir="rule-cache")` to choose a directory, or set
`KF_RULE_CACHE_DIR`; an explicit directory wins. Otherwise the OS cache directory
is used. `Rules(cache=False)` disables all cache reads and writes.

Reuse a scanner in each process. The cache stores compiled rules only. Use
a private directory owned by the runtime account. For container builds,
prewarm with the same rules, confidence, engine build and compatible CPU,
then transfer ownership of the directory and files with `COPY --chown`.
Corrupt or incompatible entries trigger recompilation. See the
[container example](https://github.com/mongodb/kingfisher/blob/main/python/examples/rule_cache.Dockerfile),
[cache example](https://github.com/mongodb/kingfisher/blob/main/python/examples/rule_cache.py) and
[cache guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#reuse-the-compiled-rule-cache) for permissions
and troubleshooting.

Use `Rules(confidence="high")` to load only high-confidence rules, or
`Rules(["company.yml"], builtins=False)` for a custom-only YAML/TOML catalog.
`Scanner(base64=False)` disables Base64 detection, and `Scanner(max_input_bytes=...)`
(also accepted by `DetectionScanner`) enforces an optional per-input byte cap before
reading oversized files into memory. Leave native entropy thresholds
at their defaults unless you intend to override every rule's threshold.

`Scanner` and `DetectionScanner` enforce custom YAML `pattern_requirements`
(character minimums, ignored substrings and Liquid checksums) for raw and Base64
matches. The `luhn_valid` and `iban_valid` boolean filters simplify offline
structured-data checksums. Run the commented [example](https://github.com/mongodb/kingfisher/blob/main/python/examples/pattern_requirements.py)
with `uv run --no-sync python python/examples/pattern_requirements.py`; output stays redacted.
See the [rule guide](https://github.com/mongodb/kingfisher/blob/main/docs/RULES.md#character-requirements) for capture semantics and filter limits.

Findings retain compact full-match component context automatically. Validation
honors `within` and explicitly supported `verify_candidates` opt-ins with the
CLI's ranking and bounded search. Identical rules and resolved inputs share
completed checks within a batch. A deadline failure can be retried once with a
larger remaining budget. Separate batches check again.
Scanning stays offline and revocation requires explicit confirmation.

Built-in PEM detectors share bounded offline structure checks with the CLI.
BER key encodings, incomplete outer markers and partial diff prefixes are kept
when they may contain real key material; these checks do not prove live validity.

For report filtering, serialize once and inspect the redacted fields:

```python
from fnmatch import fnmatchcase
from kingfisher_sdk import Scanner

findings = Scanner().scan_file("application.conf")
for finding in findings:
    data = finding.to_dict()
    if finding.visible and fnmatchcase(data["rule_id"], "betterleaks.*"):
        if data["entropy"] >= 3.5:
            print(data)
```

Native finding properties expose these fields without serializing the whole
result. Redaction retains fingerprints, entropy and content identity, which can
disclose information about guessable secrets. Keep reports access-controlled.

You can also filter confidence (`low`/`medium`/`high`), Base64 status, line/byte
location, capture-name presence, fingerprint or blob ID. Keep paths alongside
findings for path filters; `Finding` does not contain a filename. After validation,
filter `result.outcome`, `result.http_status` or `result.reason`. Retain invisible
helper findings until validation finishes. Report filters do not reduce detection
work or validation requests.

The [scan example](https://github.com/mongodb/kingfisher/blob/main/python/examples/scan.py)
supports directories, repeated `--rules-path`, `--confidence`, `--exclude`, `--rule`,
`--min-entropy`, `--base64-only`, `--no-base64`, `--unique`, per-file `--timeout`,
and Ctrl-C cancellation. Its entropy option filters output, while
`Scanner(min_entropy=...)` overrides detector thresholds. `--unique` deduplicates
reports by rule and credential value using per-run keyed digests internally; SDK `dedup=True` instead skips repeat successful
scans of identical content at the same path.

```bash
uv run --no-sync python python/examples/scan.py ~/example-repo --timeout 5 --unique --exclude '*.min.js'
uv run --no-sync python python/examples/scan.py application.conf --rule 'betterleaks.*' --min-entropy 3.5
```

The directory example skips `.git`, `.venv`, `node_modules` and symlink entries;
its path globs are not `.gitignore` syntax. The composable input APIs below support native filesystem/Git history enumeration
and archive/content expansion. `DetectionScanner` opts into shared CLI matching,
bounded nested Base64, inline-ignore and HTML/CSS checks; validation remains explicit. Enumeration and CLI deduplication can change results
compared with `kingfisher scan`. See the
[filtering and CLI comparison guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#choose-detection-and-reporting-filters).

## Detection policies, SQLite/bytecode/PDF and Git scopes

```python
from kingfisher_sdk import DetectionPolicy, Scanner, GitScope, git_inputs, expand_archives, expand_content

sources = git_inputs("./repo", scope=GitScope(since_commit="main"))
sources = expand_content(expand_archives(sources, depth=2))
for result in Scanner(policy=DetectionPolicy()).scan_inputs(sources):
    for finding in result.findings:
        if finding.visible:
            print(result.input.path, [origin.id for origin in result.input.origins], finding.to_dict())
```

`DetectionScanner()` and `Scanner(policy=DetectionPolicy())` both enable
CLI matching, inline ignores, HTML/CSS checks, full-match component windows
and suppression of overlapping fallback matches. The policy defaults to two
Base64 layers and a 64 MiB input cap for decoding. Raw scanning still runs
above that cap. Nested findings point to the outer encoded region.
Plain `Scanner()` keeps the original one-layer, uncapped Base64 behavior.
Containment checks are separate for raw input and each decoded buffer, preserving
separately encoded sibling secrets even when they share those outer offsets.
Set `cli_match_semantics=False`, `base64_max_depth=1`, and
`base64_max_input_bytes=None` to retain legacy SDK matching/decoding while choosing
context filters. Each policy can be configured independently. `expand_content` extracts SQLite SQL and `.pyc` strings without
executing SQL or bytecode. The SQLite reader works on a staged snapshot without database locks.
Use `expand_content(sources, pdf=True)` to explicitly extract PDF page text as
`document.pdf!page-N.txt`, preserving provenance and assigning offsets within each
page's UTF-8 text. Input, output, decompression and page-count limits apply; no
OCR, encrypted PDFs, embedded files, annotations, or Form XObject text extraction.
Reported page/font stream decode errors are skipped by default without losing
readable pages; `strict=True` raises on those errors instead of yielding partial pages.
Neither mode guarantees complete coverage when a codec silently recovers corruption.
See the [PDF example](https://github.com/mongodb/kingfisher/blob/main/python/examples/pdf.py)
and [limits/fallback guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#extract-pdf-page-text).
`GitScope` supports history ranges, inclusive branch roots,
time bounds, snapshots, net diffs, staged index content and unreachable objects.
`since_hours` must be positive and fit in signed 64-bit seconds; scope bounds are
validated when constructing `GitScope`.
`GitInput.origins` retains author/committer identities, times, parents and messages
through extraction. Commit metadata is shared across origins, tree comparisons
skip unchanged subtrees, and payloads load lazily. `max_blob_size`, `max_commits`
and `max_inputs` bound Git work; missing objects raise errors unless explicit
`skip_missing_blobs=True` requests warning-and-skip behavior. Use `discover=False`
to require a repository root. Non-UTF-8 paths retain their bytes as `raw_path`.
Keep messages out of logs; they may contain credentials.

Commented examples: [detection](https://github.com/mongodb/kingfisher/blob/main/python/examples/detection.py),
[SQLite/bytecode](https://github.com/mongodb/kingfisher/blob/main/python/examples/content.py),
and [Git scopes](https://github.com/mongodb/kingfisher/blob/main/python/examples/git_scopes.py).
See the [SDK guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#select-git-scopes-and-retain-provenance)
for scope semantics, extraction limits, WAL handling and controls.

## Compose enumeration and archive scanning

```python
from itertools import chain
from kingfisher_sdk import Scanner, filesystem, git_history, expand_archives

inputs = chain(filesystem(["./repo"]), git_history("./repo", refs=["HEAD"]))
for result in Scanner().scan_inputs(expand_archives(inputs, depth=2)):
    for finding in result.findings:
        if finding.visible:
            print(result.input.path, result.input.commit, finding.to_dict())
```

Supply your own Python enumerator with `ScanInput.from_file(path)` or
`ScanInput(path="config.txt", data=blob_bytes, commit=commit_hex)` instead of either
native iterator. Both use the same scanner and archive transform. Native Git
enumerates reachable file versions, including merge parents. Filesystem enumeration
honors local ignore files and skips symlinks.
Archive expansion shares CLI extractors, with explicit depth and per-root budgets.
Repeated TAR member names retain each occurrence's bytes. The byte budget also caps
intermediate decompressed streams (including TAR headers/padding); exhaustion
raises before any members from that root are yielded. Budgeted TAR/ZIP/ASAR
expansion also rejects malformed or unsafe members and staging I/O errors for the
whole root, without yielding partial members. Other shared format extractors retain
their per-format limits and may skip unreadable entries, so success does not
guarantee complete coverage. `scan()` and `scan_file()` keep their existing behavior.
Each `ScanResult` retains its source and complete findings for separate validation.

See the [input API guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#compose-filesystem-git-history-and-archives)
for formats, metadata, limits and cooperative controls, and the
[composable example](https://github.com/mongodb/kingfisher/blob/main/python/examples/inputs.py)
for `--filesystem-enumerator python` or `engine` workflows. The commented
[Git-history example](https://github.com/mongodb/kingfisher/blob/main/python/examples/git_history.py)
lets callers choose native traversal or a Python adapter using Git subprocesses;
only the latter requires Git on `PATH`. The
[archive example](https://github.com/mongodb/kingfisher/blob/main/python/examples/archives.py)
creates synthetic nested ZIPs and compares file/byte inputs, depth and budgets:

```bash
uv run --no-sync python python/examples/git_history.py ./repo --enumerator engine --all-refs
uv run --no-sync python python/examples/git_history.py ./repo --enumerator python --ref HEAD
uv run --no-sync python python/examples/archives.py --source bytes --depth 2
uv run --no-sync python python/examples/archives.py --source file --depth 1
```

Download `demo.yml` beside `archives.py` when running outside a checkout. These
examples report redacted results; validation remains a separate explicit stage.

## Scan timeouts and cancellation

```python
from kingfisher_sdk import CancellationToken, Scanner

scanner = Scanner()
cancellation = CancellationToken()
findings = scanner.scan("text to inspect", timeout=2.0, cancellation=cancellation)
# Another thread can call cancellation.cancel() while scanning runs.
```

`scan_file` accepts the same keyword arguments. Timeout values must be finite,
positive seconds; omit `timeout` for unlimited execution. An interrupted scan
raises `TimeoutError` for an expired deadline or `RuntimeError` for cancellation,
without partial findings or a dedup-cache entry. Tokens remain cancelled; create
a new token for new work.

These controls are cooperative. Checks run between matching/filtering operations,
in native match callbacks and during Base64 enumeration. File reads, decoding,
rule compilation and individual native operations cannot be preempted. Python
releases the GIL during scanning, allowing another thread to signal cancellation.
Use a separate process when a hard wall-clock execution limit is required.

Betterleaks source filters can inspect explicit metadata with
`scanner.scan_with_attributes(content, {"path": "config.env", "git.author_name": "alice"})`.
This additive method preserves the scanner's detection policy, component context,
timeout/cancellation controls and source-aware deduplication. It performs no source
acquisition. See the [detection example](https://github.com/mongodb/kingfisher/blob/main/python/examples/detection.py).

## Validate explicitly

Validation can send detected credentials to providers. Use trusted rules and
authorized inputs. For an offline test, use the [local workflow](https://github.com/mongodb/kingfisher/blob/main/python/examples/local_workflow.py)
with its loopback mock.

Custom YAML HTTP verification services can use
[OAuth2 authentication](https://github.com/mongodb/kingfisher/blob/main/docs/RULES.md#oauth2-authentication-for-http-verification-services).
Use `*_env` fields to keep credentials outside rules. Reuse a `Validator` for token
refresh and failure cooldowns.

HTTP validation uses only the primary endpoint by default.
`Validator(http_fallbacks=True)` enables up to two configured fallback environments.
`reuse_primary_validation_logic` and `reuse_primary_revocation_logic` default to
false. Each requires its own replacement URL or URLs when enabled. Existing
rules need no edits. See [fallback configuration](https://github.com/mongodb/kingfisher/blob/main/docs/RULES.md#ordered-http-fallback-endpoints)
and the [example](https://github.com/mongodb/kingfisher/blob/main/python/examples/http_fallbacks.py).

CLI `revoke --fallbacks` validates to select its target. Python result-based
revocation reuses the validated snapshot without another request or mutation
failover. Exact-ID revocation uses the primary action and rejects reserved
`VALIDATION_*` endpoint-selection variables.

SMTP URIs use the shared validator. For separate SMTP fields, the
[SMTP example](https://github.com/mongodb/kingfisher/blob/main/python/examples/validate_smtp.py)
loads custom rules and authenticates over TLS without sending email. See the
[SMTP input contract](https://github.com/mongodb/kingfisher/blob/main/docs/RULES.md#smtp-authentication)
for port fallback and outcome classification.

SMTP session cleanup has a short independent timeout so stalled cleanup writes
finish promptly after an authentication result is established.

```python
from kingfisher_sdk import Scanner, Validator

findings = Scanner().scan_file("application.conf")
validator = Validator(timeout=10, concurrency=4)
results = validator.validate(findings, timeout=30)
for result in results:
    if result.finding.visible:
        print(result.to_dict())
```

Keep the complete scan result, including invisible supporting findings, until
validation finishes. Report redacted results; do not log `finding.secret`.

For Betterleaks rules with an `analyze` program, explicitly call
`validator.analyze(result, timeout=30)` after a `verified_active` result. Analysis
reuses that result's original captures, components and private validation evidence;
it may make additional provider requests. Ordinary validation never runs analysis.
The returned identity, capabilities and metadata can contain sensitive information.
Private handoff evidence is omitted from `ValidationResult.to_dict()` and `repr`.
See the [runnable analysis example](https://github.com/mongodb/kingfisher/blob/main/python/examples/analyze.py).

For revocation, select an original verified result after separate approval.

```python
from kingfisher_sdk import Revoker

# Keep the complete list returned by Validator.validate() for this input.
ready = [r for r in results if r.finding.visible and r.revocation_ready]
for index, result in enumerate(ready):
    print(index, result.to_dict())

# After review, this call can disable or delete a real credential.
# revoked = Revoker().revoke(ready[approved_index], confirm=True)
```

Each validation result's `credential` exposes the selected supporting
findings, validation variables and resolved revocation inputs. Secrets are hidden
in `repr` and redacted by default in `credential.to_dict()`. Missing or ambiguous
components, inactive credentials and unsupported rules cannot be revoked through
this result-based API. Keep each input's complete findings until validation finishes.
The existing `revoke(rule_id, secret, variables=..., confirm=True)` API still works.

Custom actions work with the same APIs. From a repository checkout, prepare a
synthetic credential offline using the [demo rule](https://github.com/mongodb/kingfisher/blob/main/python/examples/demo.yml).

```python
from kingfisher_sdk import Rules, Revoker

rules = Rules(["python/examples/demo.yml"], builtins=False)
plan = Revoker(rules).prepare("demo_abcd1234efgh5678", provider="acme")
print(plan.candidate_rule_ids)
```

Single and batch result-based revocation retain the original custom action and
resolved inputs. Define an explicit `revocation:` action in Kingfisher YAML
or a `revoke` expression in Betterleaks v2 TOML. The [custom-rule guide](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#use-custom-revocation-rules)
shows endpoint variables and YAML, and the [local lifecycle example](https://github.com/mongodb/kingfisher/blob/main/python/examples/local_workflow.py)
runs [demo.yml](https://github.com/mongodb/kingfisher/blob/main/python/examples/demo.yml)'s action against a mock provider. The preparation
and batch examples accept repeated `--rules-path` and `--no-builtins`.

For a token obtained elsewhere, prepare candidates without knowing its rule ID:

```python
import os
from kingfisher_sdk import Revoker

revoker = Revoker()
plan = revoker.prepare(os.environ["KINGFISHER_SECRET"], provider="github")
print(plan.candidate_rule_ids)  # Offline identification; no provider requests.
results = plan.validate()      # Explicit live checks; never revokes.
# Inspect/disambiguate results before revoker.revoke(chosen_result, confirm=True).
```

`provider` accepts an exact loaded rule ID, an exact display name, or an ID family.
Exact IDs take precedence; exact names and families are case-insensitive, and
ambiguous display names require an ID. `github` selects every loaded ID in that
family (`github-...`, `github....` or `github/...`), while
`betterleaks.github-pat` selects just that exact rule. Family matching checks full
IDs and IDs without the supported catalog namespace; it excludes substrings like
`githubish` and does not classify compact IDs such as Veles's
`slackappconfigrefreshtoken` under `slack`. `Rules.resolve()` exposes this offline
selection. Typos may get suggestions, but never select fuzzy matches; globs and
CLI legacy aliases are not supported.

Preparation scans the shared catalog and filters findings. Validation checks
only detected revocation-capable candidates using supporting context, retaining
compound credential associations; it does not try every selected provider API.
Helpers aren't separately checked against providers. Preparation retains primary
matches missing required companions for actionable diagnostics; normal scanner
behavior stays unchanged.
All overlapping candidates are returned without choosing a winner. Supply source
text when a bare token lacks context/companions, or use file preparation for path-aware
rules. Omit `provider` to consider the loaded catalog. An empty `candidate_rule_ids`
means no revocable match was found. The credential could still be active. See the [selector reference](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#prepare-revocation-without-knowing-the-rule-id)
and [commented preparation example](https://github.com/mongodb/kingfisher/blob/main/python/examples/prepare_revocation.py).

Source preparation and batch revocation compose with the same validated snapshots:

```python
from kingfisher_sdk import Revoker, Validator

revoker = Revoker()
plan = revoker.prepare_from_file("application.conf", provider="github")
# For in-memory configuration: prepare_from_text(text, path="application.conf").
for candidate in plan.candidates:
    for issue in candidate.input_diagnostics:
        print(candidate.rule_id, issue.variable, issue.rule_id, issue.message)

# Explicit live checks require authorization.
# results = plan.validate(Validator(timeout=10, concurrency=4))
# After reviewing all targets and approving the batch separately:
# statuses = revoker.revoke_many(results, confirm=True, timeout=60)
```

Preparation stays offline and exposes capability flags and named missing,
ambiguous, redacted or invalid inputs without values/endpoints/error bodies.
`prepare(..., variables=...)` retains explicit supporting/endpoint overrides for
inspection and validation; detected captures/components retain precedence.
Required detected companions still need source context. `Validator.inspect()`
inspects existing complete finding groups offline; `with_variables()` clones its
execution policy and shared client with explicit overrides. Prepared validation
skips known missing validation inputs before network work. Revocation-only missing
inputs allow validation but block revocation readiness. These diagnostics do not
prove activity or every provider/expression constraint.

`revoke_many()` requires confirmation, checks the entire iterable's types before
mutation, skips non-ready results and returns one safe status per original input.
It deduplicates exact original action definitions and complete resolved inputs
within the call, preserving different AWS pairs and endpoints. Different rule IDs
remain distinct, so callers must resolve overlapping detector ambiguity first.
Failures before mutation return `failed`; ambiguous submitted actions return
`unknown`, including a mutating HTTP 429 response. Rate limiting does not prove the
action was rejected before it was applied. Processing continues without retries; response matcher
failures return `not_confirmed`, without proving the mutation did not occur.
Total deadline/cancellation/Ctrl-C stops pending actions and propagates an exception
carrying `.completed` statuses and `.pending_indices`. Interrupted in-flight actions
are unknown; inspect provider state before retrying. See the
[batch reference](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md#revoke-a-batch-explicitly) and the
[commented batch example](https://github.com/mongodb/kingfisher/blob/main/python/examples/batch_revoke.py), which stays offline by default.

The [six-provider example](https://github.com/mongodb/kingfisher/blob/main/python/examples/scan_validate_revoke.py)
scans, validates and optionally revokes AWS, GCP, Hugging Face, GitLab, Slack and
GitHub credentials. The
[local lifecycle example](https://github.com/mongodb/kingfisher/blob/main/python/examples/local_workflow.py)
uses a loopback mock and synthetic credentials. Blocking SDK operations release the
GIL; use `asyncio.to_thread` in async applications.

## Documentation and examples

- [Python guide on GitHub](https://github.com/mongodb/kingfisher/blob/main/docs/PYPI.md):
  API reference, custom YAML/TOML rules, validation outcomes, revocation, local
  `uv` builds and tests, supported platforms, and publishing.
- [Runnable Python examples](https://github.com/mongodb/kingfisher/tree/main/python/examples):
  offline scans, filesystem/Git enumeration, nested archives, live validation,
  explicit revocation and a safe local lifecycle.
- [Kingfisher repository](https://github.com/mongodb/kingfisher): source, project
  documentation, CLI features and contributions.
- [Report an issue](https://github.com/mongodb/kingfisher/issues).

For a source checkout, build and run the local example from the repository root:

```bash
uv sync --locked --no-install-project
uv run --no-sync maturin develop --locked --profile dev
uv run --no-sync python python/examples/local_workflow.py
```

For a downloaded example and a published package, use:

```bash
uv run --no-project --with kingfisher-secret-scanner python local_workflow.py
```

Download `demo.yml` beside `local_workflow.py`; the example loads that synthetic
rule by its location. Source archives include the examples and fixture together.

Provider calls also accept an optional total deadline and `CancellationToken`:
`validator.validate(findings, timeout=30, cancellation=token)` and
`revoker.revoke(..., confirm=True, timeout=10, cancellation=token)`. They check
Ctrl-C while waiting, propagate validation errors without partial results, and add no
retries. Interruption cannot undo a revocation already applied by the provider.
Batch revocation preserves completed statuses on interruption exceptions.

Archive/content transforms validate depth and byte/entry options on call while
consuming inputs lazily. Archive `max_bytes` caps cumulative extracted output;
the root input has an independent cap of the same size. Buffers and Python-byte
copies can coexist, so this is not a total memory limit. Entry accounting follows
the format: TAR/ZIP include directories, ASAR counts indexed files, and HWP counts
streams. `filesystem(max_file_size=...)` silently skips oversized files.
