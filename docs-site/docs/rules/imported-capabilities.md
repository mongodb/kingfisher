---
title: "Imported Rule Capabilities"
description: "Built-in rule capabilities, validation bindings, bare-token detection, and placeholder exclusions."
---

# Imported Rule Capabilities

`imported-rules-capabilities.yml` is Kingfisher's operational overlay for Betterleaks and Veles rules.
Detection patterns and upstream validation remain owned by their source projects; this file adds
Kingfisher-specific behavior without creating another detector catalog.

## Generic API-key confidence

The built-in `generic-api-key` overlay sets static `low` confidence; `generic-credential-uri`
stays `medium`. Generic rules are not all low confidence. `generic-password` and `generic-username`
remain excluded from the catalog. The importer removes pinned upstream confidence-only
computations from built-in filters, preserving every rejection predicate. Unknown setter layouts
fail import for review. Default CLI/Python/Node minimum medium confidence excludes `generic-api-key`
before native compilation; opt in with CLI `--confidence low`, Python `Rules(confidence="low")`,
or Node `Rules.load({ confidence: 'low' })`.

`brave-search-api-key` is also lowered to static `low` confidence because its upstream
prefix-only `BSA...` pattern matches unrelated identifiers without surrounding context; opt in
with `--confidence low`.

All rules use their configured confidence; filters cannot upgrade or downgrade findings, and there
are no runtime confidence variants. Custom Betterleaks TOML and Kingfisher YAML files remain
loadable without edits. Legacy one-string `setConfidence(...)` and `filter.setConfidence(...)`
calls are inert value passthroughs. Rejection expressions and credential-association helpers
remain active.

## Provider revocation

[Provider contracts, required inputs, limits, and first-party provenance](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md)
cover the explicitly invoked revocation bindings. Owner-ID actions require an exact full-token
mapping and independently supplied management credentials; masked list entries are not enough.
Expression bindings use the existing `Betterleaks` revocation engine and supplied `env.get`
variables. Existing YAML/TOML and existing primary actions are unchanged. Unsupported credential
families do not gain account-wide deletion or mutation failover.

## Provider validation provenance

The operational overlays below implement the published provider contracts. The pinned code
shows how the vendor sends requests or interprets their response schema. Local fixtures and
synthetic probes establish the observed status and error classification. The overlay contains
Kingfisher expressions and does not redistribute the referenced implementations.

| Existing detector | Vendor implementation and source license |
| --- | --- |
| `daytona-api-key` | The TypeScript API client implements the current-key bearer read and models the key record. [Request](https://github.com/daytonaio/daytona/blob/01c502bb1f1ff8f2885d0cd490e043736083dca8/libs/api-client/src/api/api-keys-api.ts#L216-L244), [key record](https://github.com/daytonaio/daytona/blob/01c502bb1f1ff8f2885d0cd490e043736083dca8/libs/api-client/src/models/api-key-list.ts#L17-L46), [Apache-2.0](https://github.com/daytonaio/daytona/blob/01c502bb1f1ff8f2885d0cd490e043736083dca8/libs/api-client/LICENSE). |
| `sentry-access-token`, `sentry-org-token`, `sentry-user-token` | The Sentry CLI 2.25.0 (BSD-3-Clause) and official Sentry API documentation specify `GET /api/0/` with optional `auth` and a string scope array; observed synthetic-token probes against `https://sentry.io/api/0/` returned HTTP 401 `Invalid token` for legacy/personal tokens and HTTP 401 `Invalid org token` for organization tokens (while an anonymous probe returned public HTTP 200 with `auth: null`). [Current credentials API](https://docs.sentry.io/api/users/retrieve-the-current-credentials/), [CLI request](https://github.com/getsentry/sentry-cli/blob/5e91aca685e6f680e13aa4b311007c1d94f51cef/src/api.rs#L563-L567), [CLI response](https://github.com/getsentry/sentry-cli/blob/5e91aca685e6f680e13aa4b311007c1d94f51cef/src/api.rs#L2295-L2313), [BSD-3-Clause](https://github.com/getsentry/sentry-cli/blob/5e91aca685e6f680e13aa4b311007c1d94f51cef/LICENSE). |
| `elevenlabs-api-key` | The Python SDK sets `xi-api-key`, reads the current user, and implements credential-specific self-disable. [Header](https://github.com/elevenlabs/elevenlabs-python/blob/a902350ee5da5a9dcffd03fd586766b0aef9d722/src/elevenlabs/core/client_wrapper.py#L33-L42), [user request](https://github.com/elevenlabs/elevenlabs-python/blob/a902350ee5da5a9dcffd03fd586766b0aef9d722/src/elevenlabs/user/raw_client.py#L21-L49), [self-disable request](https://github.com/elevenlabs/elevenlabs-python/blob/a902350ee5da5a9dcffd03fd586766b0aef9d722/src/elevenlabs/workspaces/api_keys/raw_client.py#L20-L58), [MIT](https://github.com/elevenlabs/elevenlabs-python/blob/a902350ee5da5a9dcffd03fd586766b0aef9d722/LICENSE). |
| `greptile-api-key` | The vendor CLI 3.8.0 (MIT) implements the cloud identity check in its published bundle at `package/dist/greptile.js`. Its public Git repository contains the installer and README. [Vendor sign-in docs](https://www.greptile.com/docs/code-review/greptile-cli#sign-in), [pinned installer repository](https://github.com/greptileai/cli/tree/7ecf571512567faf3cf496775ee131468a45c03a), [versioned npm artifact (MIT)](https://registry.npmjs.org/greptile/-/greptile-3.8.0.tgz) with integrity `sha512-niUbKwmBFzxdrBevOqf/0g+Tgg3DFwy38DnjranVCCv01bTKTIuSopeO5L8bpl0ycNegIa7lZsQYBHMFBGYFBg==`. |
| `planetscale-oauth-token` | The Go SDK shows the current-user path and response. PlanetScale documents the OAuth scope and bearer authorization separately. [Current user](https://github.com/planetscale/planetscale-go/blob/437243fcb33fabdeb5fdf98f2c5e699df862a181/planetscale/users.go#L9-L42), [Apache-2.0](https://github.com/planetscale/planetscale-go/blob/437243fcb33fabdeb5fdf98f2c5e699df862a181/LICENSE), [OAuth contract](https://api.planetscale.com/v1/openapi-spec). |

For Linear, the SDK configures GraphQL authentication with an API key or an OAuth access
token. The client secret belongs to the separate token exchange and remains detection-only.
[Linear SDK authentication](https://github.com/linear/linear/blob/2440c73cfd297aec89c85d5e46ea2c7068d4b0ba/packages/sdk/src/client.ts#L42-L69),
[MIT](https://github.com/linear/linear/blob/2440c73cfd297aec89c85d5e46ea2c7068d4b0ba/LICENSE),
[Linear token exchange](https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens).

## Format

```yaml
version: 1
betterleaks:
  upstream-rule-id:
    verify_candidates: [AWS_SECRET_ACCESS_KEY] # dependency variable names, Betterleaks only
    component_within_overrides:
      component-rule-id: 15L # tighten whole-blob component proximity windows, Betterleaks only
    bare: true | false
    confidence: low | medium | high
    authoritative: true | false
    validation: Assumed | JWT | MongoDB | CredentialUri | { type: Ethereum, content: private_key | public_key | mnemonic }
    validation_override: 'Betterleaks validation expression'
    analyze_override: 'Betterleaks analyze expression'
    references: [https://vendor.example/api-contract]
    filter_override: 'Betterleaks filter expression'
    tls_mode: strict | lax | off
    access_map:
      handler: provider
      inputs:
        input_name: finding.secret | components.component-rule-id
      reachable_2xx: true | false
    revocation:
      # Kingfisher revocation definition
    revocation_bindings:
      secret: finding.secret | components.component-rule-id
      variables:
        NAME: finding.secret | components.component-rule-id
veles:
  secrets/upstream-plugin-id:
    references: [https://vendor.example/revocation-contract]
    revocation:
      # Kingfisher revocation definition
```

## Fields

- `references` adds vendor documentation, SDK permalinks, or compatible protocol sources to the
  imported detector's `references`. Generated Betterleaks rules also link to their exact rule
  block in the pinned MIT-licensed catalog. Veles retains its pinned detector and validator source
  links. Add a reference for each supplied validation, revocation, or access-map contract.
- `component_within_overrides` tightens the proximity window (`within`) for specific upstream
  Betterleaks components (for example, narrowing a whole-blob `0` tenant-host dependency to
  `15L`). Keys must match an existing component ID on the rule and use valid `within` syntax.
- `bare` derives a context-free token pattern from the upstream Betterleaks capture. It defaults
  to `false` and is accepted only for supported single-capture layouts; unsupported upstream
  changes fail the build.
- `confidence` overrides the upstream rule confidence. Valid values are `low`, `medium`, and
  `high`.
- `authoritative` controls whether successful validation may classify a finding as an active
  credential. It defaults to `true`. Set it to `false` for broad detection rules whose matches
  must never be reported as active or valid credentials.
- `validation` attaches a Kingfisher validator. It supports `Assumed`, `JWT`, `MongoDB`,
  `CredentialUri`, and configured `Ethereum` validation for `private_key`, `public_key`, or
  `mnemonic` material. `CredentialUri` uses a named `URI` capture or falls back to `TOKEN`.
  It dispatches HTTPS to Basic Auth, `smtp` and `smtps` to
  [SMTP authentication](overview.md#smtp-authentication), and supported database
  schemes to their typed validators. Other schemes remain unverified.
- `validation_override` supplies the effective Betterleaks validation expression for an
  imported detector. Keep the binding limited to an existing upstream detector and retire it
  when the pinned upstream version provides the same authentication and result classification.
- `analyze_override` supplies the effective Betterleaks v2 `analyze` expression for an
  imported detector, typically consuming private `validation.analysis` data populated by the
  validation expression (zero extra API calls) or a read-only identity endpoint. Reviewed native
  `access_map` handlers take precedence when both are configured.
- `filter_override` adds a filter to the upstream Betterleaks filter expression. A filter returning
  true discards the finding.
- `tls_mode` declares how strictly the rule's validator should verify TLS certificates. Valid
  values are `strict` (default), `lax`, and `off`. Betterleaks has no equivalent concept, so this
  is a Kingfisher operational capability. It is **opt-in on both sides**: a rule declaring `lax`
  still gets full WebPKI verification unless the operator also runs with `--tls-mode lax`
  (`--tls-mode off` relaxes every rule regardless). Use it for validators that legitimately reach
  self-managed endpoints presenting private-CA or self-signed certificates — databases, JWKS
  endpoints on self-hosted IdPs — and not to paper over a broken certificate chain on a public
  SaaS API. The build rejects a `tls_mode` on a rule that has no validator, since it would have no
  effect.
- `access_map` selects a provider mapper and optionally supplies component values. `reachable_2xx`
  permits access mapping on a reachable 2xx response when the validator is otherwise inconclusive.
- `revocation` defines a Kingfisher revocation action.
- `revocation_bindings` maps the finding secret and validator variables to the detected secret or
  component captures. Bindings require a Betterleaks validation expression and a revocation action.

Betterleaks keys are unqualified upstream IDs such as `mongodb-connection-string`, not generated
`betterleaks.mongodb-connection-string` IDs. Veles keys, when present, are upstream plugin IDs rather than
generated `veles.*` IDs. Every entry must match a pinned, selected source rule; the build rejects
stale and unselected IDs. Each source rule ID may appear only once; combine its filter,
revocation, and other capabilities in that entry. Duplicate IDs are rejected rather than
silently replacing an earlier capability.

Veles source-precedence filters suppress only matching credential formats. Git credential
suppression also requires a Veles-covered path and complete HTTPS URL; unrelated host suffixes,
HTTP URLs, explicit ports, and empty usernames keep their Betterleaks coverage. When
Betterleaks covers a provider format cleanly with equivalent validation (or an overlay adds
equivalent validation, analysis, and revocation without truncating tokens), the corresponding
Veles selection and suppression filter are retired and preserved as legacy selector aliases
in `legacy-rule-aliases.yml` (including `secrets/cloudflareapitoken`, `secrets/digitaloceanapikey`,
`secrets/grokxaiapikey`, `secrets/herokuplatformkey`, `secrets/npmjsaccesstoken`,
`secrets/openrouter`, `secrets/postmanapikey`, `secrets/sendgrid`,
`secrets/slackappconfigaccesstoken`, and `secrets/slackappleveltoken`). Twelve Veles detectors
remain where Betterleaks lacks format coverage or truncates prefixes (such as
`secrets/slackappconfigrefreshtoken`, where Betterleaks omits `xoxe-`).

## Bare token detection (Betterleaks only)

`bare: true` derives a pattern from the pinned upstream regex during bundle generation; it does not
accept a replacement regex. It removes provider/assignment context before the reported
secret while retaining the secret format, effective scoped flags, and trailing delimiters.
The default is `false`. DeepSeek, Kimi/Moonshot, ZAI/GLM, and Voyage AI enable it in the
bundled overlay. These rules use medium confidence; MiniMax is already context-free upstream.

```yaml
version: 1
betterleaks:
  deepseek-api-key:
    bare: true
    confidence: medium
```

The importer uses `regex-syntax` HIR and requires exactly one nonempty, mandatory top-level
capture (implicit group 1 or explicit `secretGroup = 1`). Alternation/repetition inside that
capture is supported. Multiple captures, captures beneath alternation/repetition, missing
captures, and path-only rules fail import with the rule ID. Unsupported upstream changes
therefore fail the build instead of silently retaining contextual detection.

An assertion-only prefix on an already-bare pattern is preserved. Otherwise the prefix is
replaced by start-of-input or a consumed byte outside `[A-Za-z0-9_-]`. The reported secret
excludes that delimiter. Trailing constraints are retained exactly in meaning; no lookbehind
is introduced. Token lengths and alphabets are not widened, so this does not repair format
variants such as different Anthropic key lengths or missing AWS components.

Upstream filters, components, and validation remain in place. Enabling `bare` changes the full
match and removes evidence of provider identity: review any expressions using the full match
and the validator destination before opting in another rule. Bare matches are candidates;
medium confidence does not disable live validation. Detection-only scans also use the bare
pattern. This is a source-controlled build overlay, not a runtime custom-rule option.

## Placeholder exclusions

The `private-key` overlay explicitly opts into Kingfisher's offline
`malformedPrivateKey(secret)` and `testPrivateKey(secret, fragment_raw)` finding-filter helpers.
`malformedPrivateKey` checks matching PEM labels, Base64, and decoded container structure rather
than a minimum text length. Empty containers, explicit `PRIVATE_KEY` placeholders, cleanly
decoded malformed containers, periodic repeated-motif filler bodies, and non-key nested PEM
markers such as `CERTIFICATE` with bogus bodies or prose between separate PEM headers are
rejected. Known unencrypted ASN.1
containers with fewer than four Base64 bytes or an intact first quartet that cannot begin a
SEQUENCE are rejected when the remaining encoding is malformed, excluding short tokens (`xxx`,
`key`) and repeated `foo`/`bar` fixtures. Non-armor ASN.1 checks also reject mid-identifier
matches (`EXAMPLE_PRIVATE_KEY`, `MOCK_PRIVATE_KEY`) and abbreviated `MIIE...` header stubs,
while non-armor OpenSSH/OpenPGP checks require at least one Base64 quartet (excluding
punctuation/regex stubs such as `....`). Unrecognized source syntax, longer truncated keys,
and plausibly encoded undecodable armor remain findings. The helper is an additive Kingfisher
extension, not an upstream Betterleaks function; existing custom YAML/TOML rules are unchanged
unless they explicitly use it.

For the built-in `private-key` rule with this filter, the importer derives an explicit END
marker from the pinned upstream BEGIN pattern and removes its minimum body length. Short
placeholder containers then end at their own footer, allowing a following real key to be
scanned independently. Custom detector patterns and unknown upstream pattern forms are unchanged.

- PKCS#1 RSA (including multi-prime), SEC1 EC (including explicit parameters), and traditional
  DSA containers are checked for their required fields, tags, versions and complete DER consumption.
- PKCS#8 checks the outer container and known inner encodings: RSA/RSA-PSS/RSA-OAEP, EC, DSA,
  Ed25519/Ed448 and X25519/X448. RFC5958 public-key fields and attributes remain supported.
- Encrypted PKCS#8 checks the algorithm identifier, PBES2/PBKDF2/scrypt parameter structure
  when recognized, and nonempty ciphertext. Traditional PEM
  checks `Proc-Type`/`DEK-Info` headers and encoding without trying to decrypt the payload.
- OpenSSH checks magic, length-prefixed fields, key count and public records. Known unencrypted
  records also check field sizes, checkints, comments and padding. Encrypted records remain
  opaque; bcrypt options and AEAD tag framing are checked without running a KDF.
- OpenPGP checks old/new/partial packet framing and requires a secret-key or secret-subkey packet;
  known v2–v4 algorithms check public fields and unencrypted secret MPIs/checksum. Optional armor
  CRC24 is checked. Newer versions, unknown algorithms, and encrypted secret fields stay opaque.

CRLF, source-escaped newlines, adjacent/concatenated string literals, and shared per-line
comment/diff/quote prefixes are supported without evaluating source or removing arbitrary
punctuation. DER-family labels are hints: a valid key under another DER label is retained.
Unknown formats/algorithms with valid
armor, incomplete/nonstandard envelopes, candidates over 1 MiB, and DER nesting beyond 24 levels
are retained conservatively. All checks run during detection, including `--no-validate` and
Rust/Python SDK scans. No network, decryption, signing, key derivation or expensive mathematical
key-consistency tests are performed. Retained candidates still use `Assumed`, not proof of active
access; compact Ed25519 PKCS#8 keys remain detectable.

`testPrivateKey(secret, fragment_raw)` filters keys that carry unambiguous offline test or
RFC 2606 example metadata without relying on filenames or comments:

- OpenPGP secret keys whose embedded Tag 13 User ID packets are all valid UTF-8 (up to 16 UIDs;
  more or non-UTF-8 UIDs fail closed) and contain only RFC 2606/6761 reserved domains
  (`example.com`, `example.org`, `example.net`, `.example`, `.invalid`, `.test`, `.localhost`).
- Unencrypted private keys cryptographically paired via exact SubjectPublicKeyInfo (SPKI) match
  with one or more inline X.509 certificates in the same blob (`fragment_raw`), deriving public
  keys for PKCS#8 Ed25519/X25519 and PKCS#8/SEC1 P-256/P-384/P-521 keys when `[1] publicKey` is
  omitted, where every matching certificate carries unambiguous test/dummy/RFC 2606 metadata (such
  as `O=Internet Widgits Pty Ltd`, self-signed loopback/RFC 2606 subjects/SANs, or an explicit
  test/dummy CA in the Issuer DN) and binds no non-reserved domain, URI, email, uninspectable SAN
  extension/GeneralName, or non-loopback/non-documentation IP address. Encrypted keys and bundles
  exceeding 32 certificates in the scan window fail closed and are never auto-suppressed.

Additional narrow `filter_override` exclusions reduce placeholder and non-credential noise
without hiding real secrets. Review and renew these overrides whenever new rules are added or
the pinned Betterleaks import is updated:

- `gcp-service-account` applies `malformedPrivateKey` to the embedded PEM private key inside
  service-account JSON payloads so synthetic JSON fixtures with placeholder keys are discarded.
- `jwt` opts into Kingfisher's offline `malformedJwt(secret)` finding-filter helper, rejecting
  structurally invalid Base64URL/JSON tokens, unsigned (`alg: "none"`) tokens, short or
  placeholder signatures, canonical `jwt.io` sample payloads (including single-character claim
  variants using `jwt.io`'s hardcoded `iat`), and trivial single-claim placeholder `sub` tokens
  while preserving real signed JWTs.
- `mongodb-connection-string` excludes wholly unresolved variable/template passwords
  (`$(NAME)`, `${NAME}`, `$NAME`, `{{ NAME }}`, `{name}`, `&lt;...&gt;`), masked placeholders
  (`****`, `XXXX`, `...`, `REDACTED`), `SCREAMING_SNAKE`/`SCREAMING-KEBAB` and `__DUNDER__`
  secret constants, unencoded JSON/code delimiters (`"`, `'`, `{`, `}`, `/`, `?`) in the password
  slot, common dummy/leetspeak password literals, RFC 2606 `example.{com,org,net}` hosts, and
  classic loopback fixture pairs (`hello:world`, `barney:rubble`, `needs%20encoding`). Literal
  passwords paired with templated usernames/hosts or mixed literal text remain findings.
- `generic-credential-uri` combines Veles Git-credential precedence with narrow exclusions for
  placeholder/dummy/leetspeak passwords, `SCREAMING_SNAKE`/`SCREAMING-KEBAB` and `__DUNDER__`
  secret variable names, escaped/composite angle-bracket placeholders, regex wildcards (`.*`),
  trailing template-closing syntax, SSRF parser-confusion URLs (`host:port%2F...`), trivial
  loopback pairs (`u1:p1@localhost`, `foo:b%40r@`, `oof:rab@`), single-label
  `admin:admin@<host>` fixtures, and parity exclusions for RFC 2606 / loopback MongoDB fixture URIs
  filtered by `mongodb-connection-string`.
- `aws-access-token` excludes obvious English-word placeholder access key IDs (such as
  `AKIASOMEAWSACCESSKEY` or `AKIAFAKE...`).
- `gitlab-pat`, `gitlab-rrt`, `gitlab-runner-authentication-token`, and
  `gitlab-incoming-mail-address-token` exclude documented fixture placeholders (`JUST20LETTERS`,
  `nonexistenttoken`, `00112233445566778899`, `abc123_x-yzABCDEF`, including `t<N>_` token
  prefixes, and `token12345678`).
- `ibm-cloud-user-api-key` rejects accidental `bx` keyword matches embedded inside longer
  alphanumeric identifiers.
- `vercel-api-token` excludes non-secret Vercel resource/user identifier assignments (such as
  `vercelUserId` or `vercel_team_id`).
- `curl-auth-user` and `curl-auth-header` exclude case-insensitive placeholder credentials,
  single-sided `<...>` and `{...}` templates, backslash-escaped shell variables, string
  concatenation, and mock/dummy header tokens.
- `apollo-api-key.1` excludes lowercase multi-segment `snake_case` identifiers (such as C symbol
  names).
- `slack-webhook-url` excludes placeholder webhooks with repeated single-character segments
  (such as `T00000000/B00000000/XXXX...`).
- `datadog-api-key` and `datadog-application-key` require hexadecimal characters (`[0-9a-fA-F]`).

All `filter_override` checks run before live validation and apply to detection-only scans.

## Candidate verification (Betterleaks only)

`verify_candidates` names component variables allowed to participate in bounded
credential-pair verification. The importer rejects names absent from the source
rule's components. Opt-ins cover AWS access tokens, BrowserStack, ClickHouse Cloud,
MongoDB Atlas service accounts, PlanetScale, Razorpay, and Wiz. Their detection
patterns and upstream validation expressions remain unchanged. The generated AWS
session-token compatibility rule also opts in for its access-key ID and secret.

This capability permits ranked attempts against supported fixed-destination
validators, never choosing a discovered endpoint by proximity. Unsupported
validators retain strict ambiguity handling. See
[opt-in candidate verification](overview.md#opt-in-candidate-verification)
for limits, ranking, supported validators, and unresolved-result semantics.
