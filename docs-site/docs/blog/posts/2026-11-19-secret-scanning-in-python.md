---
date: 2026-11-19
title: "Find Leaked Keys and Prove They Still Work — From Any Python Service"
description: >
  Embed Kingfisher's native scanning engine in a Python worker, web handler, or
  Lambda, find credentials in the bytes you already have, and check with each
  provider whether they still work.
categories:
  - Tutorials
tags:
  - python
  - sdk
  - secret-scanning
  - git
  - validation
---

# Find Leaked Keys and Prove They Still Work — From Any Python Service

Most secret scanners can tell you a string looks like an AWS key. That still
leaves the question your on-call engineer actually cares about: does it work?
A dead test token and a live production key look the same to a regex. Only
one of them justifies paging someone.

The `kingfisher-secret-scanner` package separates detection from live checks.
It finds credentials in files, byte buffers, or Git history using the same
Rust engine as the Kingfisher CLI. You can then request live validation for
supported credentials. You can run it in a Celery task, a FastAPI
upload handler, a Lambda that watches a bucket, or a script on your laptop. It
runs in-process with no CLI to shell out to. Get it on [PyPI](https://pypi.org/project/kingfisher-secret-scanner/).

<!-- more -->

## Scan the bytes your service already has

Install the package on CPython 3.10 or later. The distribution is
`kingfisher-secret-scanner` and the import is `kingfisher_sdk`.

```bash
python -m pip install kingfisher-secret-scanner
```

```python
from kingfisher_sdk import Scanner

scanner = Scanner()
for finding in scanner.scan_file("application.conf"):
    if finding.visible:
        print(finding.to_dict())
```

`scan_file()` gives path-aware rules the filename. If your service already
holds the content, such as an upload or a message off a queue, call
`scanner.scan(data)` and skip the temporary file. When the logical filename
matters, wrap the bytes as `ScanInput(path="application.conf", data=data)` and
pass them to `scan_input()`. `to_dict()` redacts the secret and captures by
default. Paths, fingerprints and other metadata can still be sensitive.
Limit who can read the reports.

Create one `Scanner` and keep it for the life of the process. Kingfisher
compiles the selected rules (medium and high confidence by default) into a
[Vectorscan](https://github.com/VectorCamp/vectorscan) database. Vectorscan
uses SIMD to match them all in one pass over the bytes, then hands candidates
to Rust for capture confirmation. Scans release the GIL, so a thread pool can
scan in parallel. A new worker process can load compiled rules from the
on-disk cache and skip recompiling. See [how the compiled rule cache works](../../reference/python-bindings.md#reuse-the-compiled-rule-cache).

## Prove which keys still work

Detection runs offline. Calling `Validator.validate()` can send credentials
to providers such as GitHub or AWS. Use the following handler only for credentials
you are authorized to check. You can call it from a queue consumer, a web route,
or a Lambda function.

```python
from kingfisher_sdk import ScanInput, Scanner, Validator

scanner = Scanner()
validator = Validator(timeout=5, concurrency=4)


def check_upload(filename: str, data: bytes) -> list[dict]:
    """Return the credentials in this upload that still work."""
    findings = scanner.scan_input(ScanInput(path=filename, data=data))
    live = []
    # Validate the input's complete findings list so paired values, such as
    # an AWS key ID and its secret, can find each other.
    for result in validator.validate(findings):
        if result.finding.visible and result.outcome == "verified_active":
            live.append(result.to_dict())  # redacted by default
    return live
```

The handler reports only `verified_active` results. An empty list can also
mean that a check was skipped or inconclusive. Retain other outcomes for
triage. For example, `verified_inactive` indicates rejection by the provider
and `unavailable` indicates an inconclusive check such as a timeout or rate
limit. Review past exposure even if a credential no longer works.

Three details keep this fast and correct inside a service:

- **Pass the whole list, then filter.** Some credentials only work as a pair,
  such as an AWS key ID and its secret. The validator needs the helper findings
  from the same input to build the request. Filter on `visible` afterward.
- **Bound the network work.** `timeout` caps each provider request and
  `concurrency` caps how many run at once. Pass `timeout=` to `validate()` for a
  deadline on the whole batch.
- **Keep the scanner and validator for the process lifetime.** Both release
  the GIL and are safe to share across threads. In an async framework such as
  FastAPI, call the handler with `await asyncio.to_thread(check_upload, name, data)`
  to keep the event loop free.

See the [Python validation guide](../../reference/python-bindings.md#validate-explicitly)
for every outcome, custom variables, and response limits.

## Look through Git history with the same scanner

Deleting a key from the latest commit doesn't remove it from the repository.
To scan both working-tree files and local history, chain the two input
iterators. This example stays offline. If authorized, pass each group's
complete findings to the validator separately.

```python
from itertools import chain

from kingfisher_sdk import Scanner, filesystem, git_history

scanner = Scanner()
sources = chain(filesystem(["./repo"]), git_history("./repo", refs=["HEAD"]))

for group in scanner.scan_inputs(sources):
    for finding in group.findings:
        if finding.visible:
            print(group.input.path, group.input.commit, finding.to_dict())
```

`git_history` visits local commits reachable from `HEAD`. It emits each
path and blob pair once, and loads the contents as needed. The reported
commit identifies one occurrence. It may be later than the first exposure.
Working-tree inputs have no commit.
Wrap the iterator in `expand_archives(sources)` to scan inside zips
and tarballs, or yield `ScanInput` objects from your own storage adapter. The
reporting loop stays the same. See the [Git history example](https://github.com/mongodb/kingfisher/blob/main/python/examples/git_history.py)
and the [input pipeline example](https://github.com/mongodb/kingfisher/blob/main/python/examples/inputs.py).

## Try the whole flow without touching a real provider

The local workflow example runs the full lifecycle against a mock HTTP server
on localhost. It scans a synthetic token, proves it's active, revokes it, and
checks again to confirm it's dead. Run it from a Kingfisher checkout. See the [local workflow example](https://github.com/mongodb/kingfisher/blob/main/python/examples/local_workflow.py).

```bash
uv run --no-project --with kingfisher-secret-scanner python python/examples/local_workflow.py
```
