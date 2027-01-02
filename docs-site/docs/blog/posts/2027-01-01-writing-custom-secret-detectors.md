---
date: 2027-01-01
slug: writing-custom-secret-detectors
title: "Building Custom Internal Secret Detectors (Without Tanking Scan Speed)"
description: >
  A practical guide to authoring fast internal secret rules for Kingfisher:
  anchoring for the SIMD gate, testing offline with rules check and --rule-stats,
  pairing multi-part secrets with depends_on_rule, adding offline checksums, and
  validating or revoking across staging and production with --fallbacks.
categories:
  - Tutorials
tags:
  - custom-rules
  - betterleaks
  - validation
  - revocation
  - performance
---

# Building Custom Internal Secret Detectors (Without Tanking Scan Speed)

Kingfisher ships with more than 600 built-in rules covering GitHub, AWS, GCP,
Stripe, Slack, and the rest of the modern SaaS alphabet soup. That gets you 90%
of the way there on day one.

Then your platform team rolls out an internal deployment token (`acme_bt_...`),
a homegrown billing API key, or a legacy service token—and suddenly the most
dangerous credential in your company is completely invisible to every
off-the-shelf scanner on Earth.

The usual DIY attempt goes sideways in one of two ways: either the regex is so
loose it alerts on every UUID in `package-lock.json`, or a greedy wildcard
quietly turns a three-second repository scan into a three-minute space heater.

Good news: you don't need to fork Kingfisher, recompile a binary, or sacrifice
scan speed to add private rules. Here is the clean, repeatable pattern for
going from an internal token spec to a tested, fast custom rule pack in ten
minutes.

<!-- more -->

## Step 1: Write a SIMD-friendly YAML rule (no rebuild needed)

Before touching a regex, confirm three things from your internal spec (never by
guessing from a single masked token): the exact **prefix**, the allowed
**character alphabet**, and the **length**.

Save this fictional example as `acme-rules.yml` in a dedicated directory (keep
private packs separate from Kingfisher's bundled catalog and load them with
`--rules-path`):

```yaml
rules:
  - id: acme.build-token
    name: Acme build token
    pattern: '(?m)^[ \t]*ACME_BUILD_TOKEN[ \t]*=[ \t]*(acme_bt_[[:alnum:]]{24})[ \t]*\r?$'
    confidence: medium
    pattern_requirements:
      min_digits: 1
    examples:
      - 'ACME_BUILD_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y'
      - 'ACME_BUILD_TOKEN = acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y'
    negative_examples:
      - 'ACME_BUILD_TOKEN=acme_bt_KXjYWpvNNxSsLdFcRtdmQeAY'
      - 'ACME_BUILD_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y9'
      - 'ACME_BUILD_TOKEN=acme_bt_short'
      - 'OTHER_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y'
```

Three small choices here do a lot of heavy lifting:

1. **Strong literal anchors (`ACME_BUILD_TOKEN` and `acme_bt_`).** Kingfisher's
   HIR planner extracts required literals and exact prefix offsets into its
   6-lane SIMD Aho-Corasick gate. Across gigabytes of unrelated source code,
   this rule's confirmation regex never even compiles—let alone runs.
2. **One unnamed capture group for the secret.** Wrap structural context in
   `(?:...)` and put only the secret itself inside `(...)` so reports,
   redaction, and `{{ TOKEN }}` validation templates receive the exact value.
3. **Inline `examples` and `negative_examples` plus `pattern_requirements`.**
   Real near misses—an all-letter decoy, an off-by-one length, a different
   variable name—live right beside the rule and act as unit tests forever.

> **Prefer Betterleaks TOML?** `--rules-path` loads `.yml`, `.yaml`, and
> Betterleaks `.toml` files interchangeably (even recursively across a
> directory). YAML IDs stay literal (`acme.build-token`), while custom TOML IDs
> automatically receive a `custom.` prefix. If your detector is for a *public*
> third-party service rather than an internal token, contribute it upstream to
> [Betterleaks](https://github.com/betterleaks/betterleaks) so the entire
> community benefits.

## Step 2: Test offline *and* check rule speed before shipping

Never wait for production CI to tell you a custom regex is broken or slow. Run
this three-command offline checklist first:

```bash
# 1. Compile the rule and verify every positive & negative example
kingfisher rules check \
  --rules-path ./acme-rules.yml \
  --load-builtins=false \
  --warnings-as-errors \
  --no-update-check

# 2. Verify exact capture, rule ID, and exit codes on synthetic fixtures
printf '%s\n' 'ACME_BUILD_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y' > positive.env
printf '%s\n' 'ACME_BUILD_TOKEN=acme_bt_KXjYWpvNNxSsLdFcRtdmQeAY' > negative.env

kingfisher scan ./negative.env --rules-path ./acme-rules.yml \
  --load-builtins=false --no-validate --format toon --no-update-check
# Expect exit 0 (clean)

kingfisher scan ./positive.env --rules-path ./acme-rules.yml \
  --load-builtins=false --no-validate --format toon --no-update-check
# Expect exit 200 and snippet acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y

# 3. Profile confirmation/filter cost on a real repository with --rule-stats
kingfisher scan ./my-real-repo --rules-path ./acme-rules.yml \
  --no-validate --rule-stats --format json --output /dev/null
```

Check two things before calling a rule ready:

- **Built-in overlap:** Run the positive fixture *without*
  `--load-builtins=false` to make sure an existing built-in rule doesn't shadow
  or duplicate your custom rule.
- **`--rule-stats` timing:** Look at your custom rule's confirmation count and
  average/slowest timing against a real repo. If it's firing thousands of times
  and getting rejected in filters, tighten its literal anchor or context window
  before handing it to CI.

## Step 3: Multi-part credentials and offline checksums

Real internal credentials are rarely as polite as a single standalone token.
Two Kingfisher YAML features handle the messy cases cleanly without writing a
line of Rust.

### Pairing a key with a nearby secret (`depends_on_rule`)

When an internal service requires both a client ID and a client secret, define
the supporting piece as a hidden helper (`visible: false`) and link it with a
bounded line window (`within`):

```yaml
rules:
  - id: acme.service-client-id
    name: Acme service client ID
    pattern: '(?i)acme_client_id[ \t]*[=:][ \t]*["'']?(cid_[[:alnum:]]{16})["'']?'
    visible: false
    examples:
      - 'ACME_CLIENT_ID="cid_A1b2C3d4E5f6G7h8"'

  - id: acme.service-client-secret
    name: Acme service client secret
    pattern: '(?i)acme_client_secret[ \t]*[=:][ \t]*["'']?(csec_[[:alnum:]]{32})["'']?'
    depends_on_rule:
      - rule_id: acme.service-client-id
        variable: CLIENT_ID
        within: "5L"
    examples:
      - |
        ACME_CLIENT_ID="cid_A1b2C3d4E5f6G7h8"
        ACME_CLIENT_SECRET="csec_K9m8N7p6Q5r4S3t2U1v0W9x8Y7z6A5b4"
```

Because `visible: false` helpers are deferred until a dependent primary rule
actually matches in the same blob, they add virtually zero overhead on clean
files. When multiple distinct client IDs sit inside the same `5L` window,
Kingfisher refuses to guess—unless you explicitly opt into bounded
try-and-verify pairing with `verify_candidates: true` on a fixed-origin
validator.

### Rejecting lookalikes offline with `checksum`

If your internal token or structured identifier carries a check digit—like a
Luhn or IBAN checksum—enforce it right inside `pattern_requirements` so
malformed decoys die before reporting or validation:

```yaml
    pattern_requirements:
      checksum:
        actual:
          template: '{{ MATCH | luhn_valid }}'
        expected: 'true'
```

## Step 4: Safe live validation and staging/prod `--fallbacks`

Detection tells you a token *looks* right; live validation proves it still
works. For an internal API, add an `Http` validator (checking a specific
authenticated response marker—never just `HTTP 200`, which an unauthenticated
login page might happily return!), and optionally a `revocation:` action.

What if the exact same token format can belong to **production** or
**staging**? Rather than duplicating the whole rule—or widening credential
destinations silently—add an opt-in `fallbacks:` list (up to two fallback
environments, three environments total):

```yaml
rules:
  - id: acme.service-token
    name: Acme service token
    pattern: '\b(acme_svc_[[:alnum:]]{32})\b'
    examples:
      - 'acme_svc_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6'
    negative_examples:
      - 'acme_svc_short'
    validation:
      type: Http
      content:
        request:
          method: GET
          url: https://api.acme.example.invalid/v1/whoami
          headers:
            Authorization: "Bearer {{ TOKEN }}"
          response_matcher:
            - type: StatusMatch
              status: [200]
            - type: JsonValid
            - type: WordMatch
              words: ['"authenticated":true']
    revocation:
      type: Http
      content:
        request:
          method: DELETE
          url: https://api.acme.example.invalid/v1/tokens/self
          headers:
            Authorization: "Bearer {{ TOKEN }}"
          response_matcher:
            - type: StatusMatch
              status: [204]
    fallbacks:
      - id: staging
        reuse_primary_validation_logic: true
        url: https://staging.acme.example.invalid/v1/whoami
        reuse_primary_revocation_logic: true
        revocation_url: https://staging.acme.example.invalid/v1/tokens/self
```

Notice the strict guardrails baked into this design:

- **100% opt-in and backward compatible.** Existing YAML and Betterleaks TOML
  rules need zero changes. Without `--fallbacks`, Kingfisher contacts *only*
  the primary URL and never touches fallback endpoints.
- **Logic reuse never inherits primary URLs.** Both
  `reuse_primary_validation_logic` and `reuse_primary_revocation_logic` default
  to `false`, stay independent of each other (reusing validation never enables
  revocation reuse), and require you to spell out each fallback target URL
  explicitly.
- **No mutation failover.** `scan` and `validate` never revoke credentials.
  When an authorized responder runs `kingfisher revoke --fallbacks`, Kingfisher
  validates internally first to identify which environment owns the token, then
  executes *only* that environment's revocation action—never blindly firing
  `DELETE` requests across multiple clusters.

```bash
# Validate against primary, then staging only when --fallbacks is passed
kingfisher scan ./repo --rules-path ./acme-rules.yml --fallbacks --redact --format toon

# Explicit revocation with environment selection
printf '%s' "$DISPOSABLE_TOKEN" | kingfisher revoke \
  --rules-path ./acme-rules.yml --rule acme.service-token --fallbacks -
```

### Validating against private internal endpoints safely

By default, Kingfisher's SSRF protection blocks validation requests to private
or loopback IP ranges. When your internal verifier lives on a corporate RFC
1918 network, skip the blanket `--allow-internal-ips` sledgehammer and scope
the exception strictly to your custom rule family in `kingfisher.yaml`:

```yaml
global:
  enable_internal_ips_for:
    - 'acme.*'
```

## Shortcut: Let your coding agent draft the first version

If you have a token specification handy, you don't even have to hand-write the
boilerplate. Kingfisher ships a
[copyable agent prompt in the Custom Rules guide](../../rules/overview.md#ask-an-agent-to-add-a-rule)
that instructs a coding agent to check existing coverage, write a tight YAML
rule with synthetic examples and near misses, verify it with `rules check`,
scan positive/negative fixtures offline, and check for overlap with built-ins—
without touching the bundled catalog or using real credentials.

Give it your format spec, run `--rule-stats` on a real repo, drop the verified
YAML into your shared `--rules-path` directory, and your internal secrets get
the exact same sub-second SIMD protection as every built-in provider.

---

For the full YAML schema, Betterleaks v2 expression functions, cryptographic
validators, and multi-step revocation flows, dive into the
[Custom Rules Guide](../../rules/overview.md) and
[Why Kingfisher Is Fast Without Vectorscan](../../reference/performance.md).
