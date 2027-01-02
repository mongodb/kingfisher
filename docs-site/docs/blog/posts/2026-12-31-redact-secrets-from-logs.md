---
date: 2026-12-31
slug: redact-secrets-from-logs
title: "Redacting Secrets from Incident Logs and Live Streams"
description: >
  How to share a retry timeline without leaking credentials, scrub live log
  streams before they hit your SIEM, and send vendor support only what they
  need using kingfisher redact.
categories:
  - Tutorials
tags:
  - redaction
  - incident-response
  - logging
  - siem
---

# Redacting Secrets from Incident Logs and Live Streams

It is 2:14 a.m. Pacific (`10:14Z`), a production integration is throwing
intermittent `HTTP 401` errors, and the incident channel has narrowed the
mystery down to one question:

> *"Request `req-42` failed twice and succeeded on attempt 3. Did the client
> actually refresh its token between retries, or did it hammer the API with the
> same stale credential?"*

You pull the debug log off the host, and the answer is sitting right there on
three neat, consecutive lines. There is just one catch: whoever added debug
logging printed the raw bearer token on every single attempt.

Pasting those lines into the incident channel is a great way to turn a routine
retry bug into an emergency credential-rotation party. Manually swapping every
token out for `***` isn't much better. You erase the one clue everyone actually
needs (whether attempts 1 and 2 sent the *same* token), and sanitizing logs by
hand at 2 a.m. is how people miss the Base64-encoded header on line 4 or the
private key dangling ten lines down.

This is exactly the mess `kingfisher redact` was built for: offline redaction
that is fast enough to sit in front of a production log stream and careful
enough to preserve the diagnostic story while scrubbing out the credentials.

<!-- more -->

Before we touch the log, two quick things are worth clearing up about
`kingfisher redact`:

- **It runs completely offline.** It never contacts GitHub, AWS, or any other
  provider to validate credentials, and it defaults to `--confidence low` so it
  errs on the side of masking rather than letting a real key slip through.
- **It is not `kingfisher scan --redact`.** `scan --redact` only masks secrets
  inside a scan report while leaving the source files alone. `kingfisher redact`
  rewrites the UTF-8 text or live stream itself while keeping the rest of each
  line intact.

## 2:14 a.m.: Answering the incident channel without burning the keys

If you want to follow along locally, [install Kingfisher](../../getting-started/installation.md)
and create a small synthetic `incident.log` in an empty directory. We assemble
the two fake GitHub tokens from shell variables so nothing resembling a raw
credential has to sit in a script.

```bash
first=M8t6Ry3dB9qF2cK7hJ4vL5pN1xZ0sU6wE8aD
second=p7R3k9Mx2N5q8W4b6C1d0F9h3J7s5V2x8L4z
cat > incident.log <<EOF
10:14:00Z request=req-42 attempt=1 status=401 token=ghp_${first}
10:14:01Z request=req-42 attempt=2 status=401 token=ghp_${first}
10:14:03Z request=req-42 attempt=3 status=200 token=ghp_${second}
EOF
```

Leave the original log wherever restricted incident artifacts live. To make a
safe copy for the incident channel without losing track of which attempts shared
a token, include `{n}` in the `--replacement` template:

```bash
kingfisher redact incident.log --replacement '[SECRET:{n}]' \
  --output incident.redacted.log --stats
```

Kingfisher writes a stats line to stderr (`records=3`, `redactions=3`, counting
all three replacements even though only two distinct tokens appeared) and saves
`incident.redacted.log`:

```text
10:14:00Z request=req-42 attempt=1 status=401 token=[SECRET:1]
10:14:01Z request=req-42 attempt=2 status=401 token=[SECRET:1]
10:14:03Z request=req-42 attempt=3 status=200 token=[SECRET:2]
```

There's your answer. Attempt 1 and attempt 2 both sent `[SECRET:1]`. The client
didn't rotate to `[SECRET:2]` until attempt 3, which immediately returned `200`.
Now the engineer digging into the token-refresh loop has an exact lead, and
nobody had to paste live credentials into chat to get it.

A couple of thoughtful guardrails happen quietly here:

- `--output` creates a brand-new file with mode `0600` on Unix and refuses to
  overwrite an existing path. If redaction fails mid-run, the partial output
  file is cleaned up automatically.
- `{n}` numbering starts fresh on every run, so compare `[SECRET:1]` and
  `[SECRET:2]` only within the same output.

## 2:30 a.m.: Catching the stream before the SIEM makes it immortal

The incident channel has its answer, and someone is already drafting the fix
for the retry loop. Then a quiet voice on the bridge asks the follow-up nobody
wanted to hear:

> *"Hey… isn't our log forwarder shipping this exact debug stream straight into
> the SIEM right now?"*

Once a secret lands in a SIEM, it achieves a kind of digital immortality. It
shows up in saved searches, alert emails, ad-hoc CSV exports, and cold-storage
buckets with retention policies that outlive most microservices.

While the application fix rolls out, you can drop `kingfisher redact` straight
between the application and the log forwarder. With no input path, Kingfisher
reads standard input line by line and writes redacted lines to standard output.

Try it locally against our sample first:

```bash
kingfisher redact < incident.log
```

Every token becomes `[REDACTED]`. The simpler default works well for SIEM
ingestion, where analysts already correlate events by `request=req-42`.

To wire it into a live pipeline (substituting your own application and a
forwarder reading stdin), put `2>&1` *before* the pipe:

```bash
set -o pipefail
./my-app 2>&1 | kingfisher redact | ./siem-forwarder
```

That `2>&1` placement does real work. Error paths and HTTP stack traces love
printing `Authorization` headers to stderr; without `2>&1`, stderr walks right
around Kingfisher untouched. While you're checking the host, make sure another
daemon or container sidecar isn't quietly shipping the raw log file out the
back door.

Before rolling this out for real, send the synthetic `incident.log` through a
staging pipeline and search for `req-42` at the destination. Confirm all three
events landed, your field parsers still recognize `status=401`, and neither
synthetic token survived the trip.

### Strict mode vs. `--resilient` (because real logs are weird)

Production logs never behave like textbook fixtures. Sooner or later, a
misbehaving dependency will emit a stray NUL byte, broken UTF-8, a single
40 MiB minified JSON line, or a truncated `-----BEGIN PRIVATE KEY-----` header
with no closing footer.

By default, `kingfisher redact` fails closed: invalid UTF-8, a NUL byte, or a
line over 32 MiB stops the run. Paired with Bash's `set -o pipefail`, a wrapper
script can detect that redaction aborted even if the downstream forwarder exits
cleanly. Keep in mind that lines already flushed to stdout cannot be recalled,
so monitor collector health separately.

If you are tailing a noisy, long-running stream where one corrupted line
shouldn't take down the whole log pipeline, pass `--resilient`:

```bash
# Follow a rotating log file starting with the next appended line
tail -n 0 -F ./app.log | kingfisher redact --resilient

# Or stream straight from Kubernetes
kubectl logs deploy/api -f | kingfisher redact --resilient
```

`--resilient` keeps moving on malformed bytes, auto-resets an unclosed PEM
private-key guard after 256 lines by default (`--max-pem-lines`), and splits
oversized lines into windows sized to `--max-record-bytes` (32 MiB by default)
overlapping by up to 4 KiB. The honest tradeoff is built into that windowing:
if a secret straddles an oversized window boundary, it can be missed. Review
[how `--resilient` handles errors](../../usage/basic-scanning.md#choose-record-and-error-handling)
before deciding which failure mode fits your pipeline.

### Why putting it in a log pipe isn't crazy

Most engineers reasonably flinch at the idea of running hundreds of
secret-detection rules inline against production logs. Under the hood,
`kingfisher redact` streams 256 KiB line-aligned chunks across bounded parallel
workers (`--jobs 0`, auto-scaling up to 16 CPUs) behind Kingfisher's 6-lane
SIMD prefilter, while preserving exact line order, `{n}` numbering, and
immediate live-pipe flushing.

In our [offline redaction benchmarks](../../reference/performance.md#offline-log-redaction)
on an Apple M4 Max, default parallel streaming processed a **1 GiB log file in
0.29 seconds (3,476 MiB/s)** with a token every 128 lines, and **0.43 seconds
(2,361 MiB/s)** with a token every 8 lines, staying under 70 MiB of peak memory.
On live pipes, once rules are loaded, median per-line round-trip latency sits
around **30 microseconds**.

A few less-obvious safeguards ride along for free:

- **Nested Base64 decoding** (up to depth 2 by default) catches credentials
  tucked inside encoded payloads.
- **Hidden helper rules stay active**, so partial secrets like a lone AWS
  secret access key get redacted even when their companion key ID wasn't
  printed on the same line.
- **Inline ignore comments are ignored.** An errant `kingfisher:ignore` buried
  inside untrusted log text never gets a free pass out of redaction.

## 9:00 a.m.: Sending the vendor *only* what they need

Morning arrives. You open a support ticket with the API vendor, and their
engineer asks for the exact timestamps of the two `401` responses so they can
check their edge logs. They don't need the `200`, they don't need the rest of
your debug file, and they certainly don't need to know whether two tokens
matched.

Since each sample event fits on one line, filter first with `awk` and pipe only
the matching lines through Kingfisher:

```bash
set -o pipefail
awk '$2 == "request=req-42" && $4 == "status=401"' incident.log |
  kingfisher redact --output vendor.log --stats
```

Check that the pipeline succeeded, then inspect `vendor.log`. Expect just the
two `401` lines with timestamps, request ID, and attempt numbers intact, and
both token fields replaced with `[REDACTED]`.

Two quick things to watch for before attaching any excerpt to an external
ticket:

1. **Keep multiline records together.** Streaming mode tracks multiline PEM
   private keys across lines automatically, *as long as* you didn't slice off
   the `-----BEGIN ... PRIVATE KEY-----` header with `grep` or `awk` first. If
   support asks for a pretty-printed YAML or JSON config snippet where keys and
   values span lines, use
   [`--whole` on an excerpt up to 32 MiB](../../usage/basic-scanning.md#match-secrets-across-lines-with-whole).
2. **Still read the file with human eyes.** Kingfisher replaces credentials
   that match its rules. If a noisy rule keeps chewing up harmless correlation
   IDs in your log format, you can exclude it with
   [`--exclude-rule`](../../usage/basic-scanning.md#select-redaction-rules) or
   share defaults via [`--config logs.yaml`](../../usage/configuration.md#offline-redaction)
   (just keep `betterleaks.private-key` enabled for PEM protection). Even then,
   secret detectors don't hunt for customer emails, internal hostnames, or
   proprietary request bodies. Give `vendor.log` a thirty-second read before
   hitting Send.

## 9:15 a.m.: Cleaning up yesterday's rotated log (without erasing it)

Before closing out the incident, you notice `app.log.1`, last night's rotated
log file, still sitting on disk with the same leaked tokens inside.

`kingfisher redact` intentionally has no `--in-place` flag, and whatever you
do, resist the urge to run `kingfisher redact app.log.1 > app.log.1`. The shell
truncates the target file before Kingfisher ever opens it, which is an
impressively fast way to redact a log down to zero bytes.

Instead, verify the application has finished rotating to a fresh file, write to
a sibling path, and swap it in only on success:

```bash
log=./app.log.1
kingfisher redact "$log" --output "$log.redacted" --stats &&
  mv -f "$log.redacted" "$log"
```

Because `--output` creates a new `0600` file owned by you, adjust ownership or
permissions before the `mv` if a collector needs to read it. Keep in mind that
backups, snapshots, and any copies already shipped off the host still hold the
original text.

## After the dust settles: Redaction is a seatbelt, not a fix

`kingfisher redact` buys you calm during an incident and keeps accidental leaks
out of Slack, vendor tickets, and SIEM archives. It is still a seatbelt, not a
reason to keep printing bearer tokens in debug logs.

Once the fire is out, strip the token from the application's log statement and
keep the fields that actually help debug retries: timestamp, `request=req-42`,
attempt number, and status code. The
[OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)
is a solid checklist for what else shouldn't be riding along in application
logs.

And if a real credential already escaped into a ticket, chat channel, or SIEM
before redaction was in place, scrubbing a fresh copy doesn't un-ring that
bell. Follow the [defender workflow](../../usage/defender-workflow.md) to
investigate the exposure and rotate or revoke the credential.

*(Building your own log shipper or internal tooling in Rust? The exact same
`Redactor` engine is available in the
[`kingfisher-scanner` crate](../../reference/library.md#offline-text-and-stream-redaction).)*
