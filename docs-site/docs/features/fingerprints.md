---
title: "Finding Fingerprints"
description: "Stable fingerprints for deduplication and tracking of discovered secrets across scans."
---

# Finding Fingerprints

Use a finding’s **64-bit fingerprint** to correlate reports with a [baseline](../usage/baseline.md)
or an [alert](../usage/alerts.md). The fingerprint identifies a value at a byte range within a
source type. The CLI uses a separate key to group repeated credentials during a scan.

### How the *reported* fingerprint is calculated

Kingfisher hashes these four fields, concatenated in order, with XXH3-64.

1. The selected finding value as UTF-8 bytes.
2. The origin label (`git`, `file` or `ext`).
3. The starting byte offset as a little-endian `u64`.
4. The ending byte offset as a little-endian `u64`.

JSON reports store the result as a decimal string in `findings[].finding.fingerprint`.
Keep it as a string to preserve all 64 bits. In SARIF, read
`runs[].results[].partialFingerprints.fingerprint`.

### Why content-based hashing is used

Rotating the credential or inserting text before it usually changes its fingerprint.
The path, repository, commit and rule ID are absent from the hash. Two files with the
same secret at the same offsets and the same origin type can share a fingerprint.
Version 2 baselines scope fingerprints to a repository. For location-by-location
comparisons, use [`kingfisher diff`](../usage/basic-scanning.md#compare-reports).

Treat reports as sensitive even when you use fingerprints. XXH3 is a non-cryptographic
hash, and unredacted reports can include the original value and generated commands.

### Why deduplication is credential-focused

By default the CLI groups repeated matches using a BLAKE3 digest of the rule ID,
matched content and origin class. Files and Git share a class, while extended
sources use a separate one. Known provider repository IDs are scoped to their
host, so matches from different identified repositories stay separate.
Component associations can also distinguish otherwise identical matches.

### Controlling deduplication

Use `--no-dedup` to investigate all occurrences, including copies at different paths
or byte offsets. This leaves the reported fingerprint calculation unchanged.

```bash
kingfisher scan ./repo --no-dedup --no-validate --redact --format json
```
