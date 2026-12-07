# Credential coverage audit

## Market evidence and detector coverage

The November 28, 2026 audit compared candidate AI and developer-infrastructure providers and
credential families.
The machine-readable matrix records exact detector IDs where available, per-pattern validity
checks, market placements for the reviewed targets, and counts of the ranking rows reviewed.
The rankings measure different things and should not be combined into a single growth score.
The [provider selection map](PROVIDER_SELECTION.md) cites public issues and market reports
for the catalog additions.

- Brex's December 2025 spend-growth chart includes Firecrawl #7, Exa #10, Vast.ai #11,
  Deepgram #19, Linear #29, Sentry #33, ElevenLabs #37, AssemblyAI #38, Hex #40, Attio #42,
  and Alchemy #43. The May 2026 chart includes Modal #5, Linear #8, ElevenLabs #13,
  Lovable #14, Exa #23, and PlanetScale #25. [Brex December 2025](https://www.brex.com/journal/brex-benchmark-december-2025), [Brex May 2026](https://www.brex.com/journal/brex-benchmark-may-2026).
- Ramp's November report separates breakout growth relative to business size from growth in
  market share. The embedded vendor table lists Cerebras #2 and Modal #8 in the first column,
  and Lovable #2 and ElevenLabs #4 in the second. The November AI Index's October
  adoption dataset lists DeepSeek at about 0.20% of Ramp businesses. [Ramp vendor report](https://ramp.com/data/top-saas-vendors-on-ramp-nov-2026), [vendor table data](https://datawrapper.dwcdn.net/kV9G8/1/dataset.csv), [Ramp AI Index](https://ramp.com/data/ai-index-nov-2026), [adoption data](https://datawrapper.dwcdn.net/236hG/2/dataset.csv).
- Vertice's October update ranks Q3 year-over-year new-contract spend growth. Anthropic and
  Cursor lead a top ten outside the newly added targets. Ahrefs measures
  year-over-year brand-search growth. Its October AI ranking includes Lovable #5, Baseten #9,
  ElevenLabs #15, Weaviate #31, Deepgram #40 and Modal #49. Its SaaS ranking includes
  Infisical #7. [Vertice Q3 growth](https://www.vertice.one/insights/fastest-growing-saas-vendors), [Ahrefs AI ranking](https://ahrefs.com/blog/fastest-growing-ai-companies/), [Ahrefs SaaS ranking](https://ahrefs.com/blog/fastest-growing-companies-and-startups/).
- ARR Club's latest November list mentions Daytona, E2B, Amp and ElevenLabs as
  unranked signals. October ranks Moonshot #2 and mentions Modal, Daytona,
  Blacksmith, Railway, Exa and Greptile. September ranks Modal #1. Direct named lookup found
  public profiles for many reviewed providers, including Prime Intellect, Baseten, Browserbase,
  Browser Use, Fireworks, Nango, n8n, Helicone, Glean, Hightouch and Linear. A profile is a
  directory entry. Reported revenue/rank remains attributed to ARR Club. [November](https://www.arr.club/rankings/2026/11), [October](https://www.arr.club/rankings/2026/10), [September](https://www.arr.club/rankings/2026/09), [ARR Club methodology context](https://www.arr.club/).

### Coverage findings

| Catalog | Named providers with detector evidence | Evidence for validation |
| --- | ---: | --- |
| Betterleaks v2.0.0-rc.17, also Kingfisher's pin | 18 | Explicit `validate` fields. Greptile, Deepgram, AssemblyAI, PlanetScale OAuth and Linear client secret have upstream detection and lack validation for the exact targeted credentials. |
| Betterleaks v1.10.1, latest stable | 14 | Rule-level validation metadata. Daytona is the only named provider added between this stable release and the pinned candidate. |
| Titus public Git tree | 15 | Separate validator filenames or fixtures for eight named providers, including Exa, Cerebras, DeepSeek and Alchemy. These paths cannot establish the exact credential family or behavior. |
| GitHub public supported provider patterns | 7 | The public flag indicates validity checks for the DeepSeek key and Sentry personal token. PlanetScale OAuth is listed without validity checks. Linear's listed OAuth access token is a different credential from its client secret. |

- Betterleaks compared at v2.0.0-rc.17 `768c4b6a5c6fd9a85bff89435fa4750dd2d814fa` and
  v1.10.1 `39d5bdcf34db54e944facac5cf6e8b03db5e2b99`. The prepared Kingfisher catalog
  supplies detector IDs for all eighteen scoped Betterleaks families, with current local
  operational overlays assessed separately. rc.17 adds Composio, E2B, and Firecrawl for
  the scoped providers. [Betterleaks releases](https://github.com/betterleaks/betterleaks/releases), [pinned catalog](https://github.com/betterleaks/betterleaks/blob/768c4b6a5c6fd9a85bff89435fa4750dd2d814fa/config/betterleaks.toml).
- Titus was compared at `2e90f245f5c0fad57462d496107d3202ed52a9c2` using names and public
  path metadata. Provider-level overlap includes Baseten, Vast.ai, Firecrawl, and Exa.
  A name match leaves credential format, authorship, and operational parity
  open. [Titus rule paths](https://github.com/praetorian-inc/titus/tree/2e90f245f5c0fad57462d496107d3202ed52a9c2/pkg/rule/rules), [Titus validator paths](https://github.com/praetorian-inc/titus/tree/2e90f245f5c0fad57462d496107d3202ed52a9c2/pkg/validator).
- GitHub's 532 public provider-pattern entries include DeepSeek, Neon, Temporal,
  Lovable, Sentry, PlanetScale and related Linear credentials among those requested. The
  `hexpm_api_key` row belongs to Hex.pm, distinct from the Hex data workspace. Generic and
  AI-detected patterns do not establish a vendor-specific match. [GitHub supported patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns#supported-provider-patterns).

Many reviewed targets had no named detector evidence across the three comparator catalogs,
including Modal, Blacksmith, Browserbase, Browser Use, Convex, Railway, Inngest, Trigger.dev,
Dagger, Hex and LiveKit.

An omitted entry means the snapshot supplied no explicit evidence within its scope.


## Maintain the backlog

Use the [dated comparison snapshot](coverage-comparison.json) to review exact credential
families and [provider provenance](PROVENANCE.md) to review format and endpoint sources.
The [priority inputs](coverage-priorities.tsv) hold the scoring inputs. The ratings
are maintainer judgments on a 0–5 scale. Update the supporting evidence when changing a rating.

| Criterion | Weight | How to rate it |
| --- | ---: | --- |
| Blast radius | 30% | Range from single read-only object to organization-wide data, identities, or execution |
| Leak likelihood | 25% | Consider CI variables, local configuration, copied headers and deployment workflows |
| Adoption and growth | 20% | Use recent spend, observed adoption, brand-search or revenue signals and record the source |
| Detection precision | 15% | Favor stable prefixes or contextual formats with reliable capture boundaries |
| Validation feasibility | 10% | Favor documented, scoped, cheap read-only authentication checks |

The score is the weighted sum of the five ratings divided by five. Keep provider aliases
specific and inspect proposed matches for unrelated names. Record coverage per credential
type. A token, client secret, signing key, or service credential for the same vendor can
have different authority and validation requirements.

1. Review the current releases and dated market sources above. Record the source, date,
   and metric for each market signal used to add or prioritize a candidate.
2. Build the local CLI and regenerate the prepared catalog before comparing. Reinventory
   the custom pack and the bundled catalog with the tool below. `--unvalidated` adds all
   visible rules with no configured validator, including rules outside the priority list.
3. Record comparator detector IDs or paths, source revision or date, and any publicly
   documented validation flags. To rerun comparisons with a newer snapshot, save a JSON
   array of IDs for each catalog and pass `--catalog LABEL=PATH` once per catalog. Import
   only inventory evidence. Source rule formats and requests independently from the vendor.
4. Verify public and synthetic rejection controls, replay the documented success and
   uncertainty cases locally, and update provenance before marking a gap addressed. Track
   issued-key tests and revocation separately.

```sh
cargo build --locked -p kingfisher-bin
python3 custom-rules/llm-providers/coverage_audit.py --unvalidated
python3 custom-rules/llm-providers/coverage_audit.py --compare
python3 custom-rules/llm-providers/coverage_audit.py --catalog Comparator=public-ids.json
```

## Implemented and remaining coverage

- The bundled first-party provider rule set ships **91 built-in rules** across **43 provider files**
  (**74 visible detectors**, **17 hidden components**, **52 live validators**, and **3 direct
  revocations**). The prepared bundle also retains nine updated validator bindings on existing
  Betterleaks detector IDs.
- The first-party provider pack adds focused detection for providers with corroborated first-party
  formats. Existing bundled Daytona, Cerebras, DeepSeek, MiniMax, Moonshot (Kimi), Mem0,
  Neon, and Temporal Cloud API keys stay on their source detector IDs. Existing Fireworks,
  Browserbase, and Exa rules already cover the cited formats. Betterleaks v2.0.0-rc.17 adds
  E2B, Firecrawl, and Composio detectors, but the reviewed formats are narrower than this
  pack: E2B's 64-hex keys, Firecrawl's UUID-shaped keys, and Composio's longer project,
  organization, user, and consumer forms still need the first-party rules. Retire each rule
  only after the pinned catalog covers its examples and response checks.

  The rc.17 replacement review checked the 18 new upstream IDs and existing Betterleaks
  detectors with newly added or stronger live validation against the first-party
  connection-string rules, the selected Veles families, and this provider pack. Four Veles
  detectors (`secrets/grokxaiapikey`, `secrets/openrouter`, `secrets/postmanapikey`, and
  `secrets/sendgrid`) were retired in favor of live-validated Betterleaks rules
  (`betterleaks.xai-api-key`, `betterleaks.openrouter-api-key`,
  `betterleaks.postman-api-token`, and `betterleaks.sendgrid-api-token`, preserving
  SendGrid access-map dispatch on the Betterleaks rule), leaving 18 selected Veles
  families. None of the first-party connection-string rules was replaced. Only Composio,
  E2B, and Firecrawl overlap this provider pack, and scanning the positive examples with
  upstream rules alone found no rule fully covered: the E2B built-in matches the two 40-hex
  examples but misses the 64-hex key, and the Firecrawl and Composio built-ins match none of the
  examples. The other 15 new IDs add previously unrepresented providers.
  Retire a first-party rule only when the pinned built-in covers all its examples and its
  validation contract. Temporal
  mTLS private keys are covered by the generic private-key detector. The audit found no
  Temporal-specific certificate and key pairing path for live validation.
- The prepared bundle now checks provider-specific authentication results for Daytona, the
  three Sentry families, ElevenLabs, Deepgram, AssemblyAI, Greptile, and PlanetScale OAuth.
  Greptile requires explicit `GREPTILE_API_BASE_URL=https://api.greptile.com` to distinguish
  cloud from self-hosted credentials. Linear's bundled client-secret detector continues to
  report matching credentials. The vendor's documented exchange needs a client identity
  and creates or rotates tokens, so it supplies no read-only validation path for the secret.
- E2B, Firecrawl, Glean, n8n, Browser Use, LiveKit, Nango, Inngest, Trigger.dev,
  Qdrant databases, Weaviate, and Turso databases use explicit cloud or region routing.
  Missing, ambiguous, private or malformed endpoint context skips cloud validation (for Glean,
  OAuth JWTs whose `iss` claim names `https://<instance>-be.glean.com/oauth` can also resolve
  the tenant backend automatically when no explicit `GLEAN_SERVER_URL` component is present).
- Detection-only cases include Modal OAuth secrets, refresh and webhook proxy tokens,
  Convex preview keys, Composio User and Consumer keys, Amp `amp_pat_` personal access tokens,
  Dagger legacy unprefixed tokens, Infisical credentials,
  Tinybird, Inngest event keys, and LiteLLM and Helicone gateway credentials.
  Their key-specific blockers and revocation surfaces are in the
  [provenance record](PROVENANCE.md).
- Attio analysis reports read/write capabilities from explicit scopes. Railway project
  analysis records the authenticated project and environment. The Sentry and Daytona
  bindings preserve their existing analysis inputs. Convex PAT, Amp `sgamp_` access tokens,
  and Turso platform API tokens support explicit candidate-targeted revocation in the custom pack.
  ElevenLabs supports explicit self-disable through its bundled rule. Mutation checks used
  local mocks (with Amp `sgamp_` and Turso platform API token revocation also verified live).
- Permission and IP restrictions remain inconclusive for credential validity. A validator
  retains its HTTP status so an authorization denial can be distinguished from a timeout
  or service failure. A declared validator does not establish support for every scope or
  successful validation with an issued key. Broad inventory checks flag missing validators.
  Behavioral review still needs provider-specific evidence for each credential family.

## Validation of existing Betterleaks detectors

The pinned catalog already detects all seven credential families. The changes below keep its
patterns, IDs, filters, and confidence settings. The independent sources establish request and
response contracts. The [overlay provenance](../../crates/kingfisher-rules/data/imported-rules-capabilities.md#provider-validation-provenance)
links to the exact vendor code and source licenses. The bindings can be retired once a pinned
Betterleaks release provides equivalent request routing and outcome classification.

| Provider and existing rule IDs | Validation and evidence |
| --- | --- |
| Sentry (`sentry-access-token`, `sentry-org-token`, `sentry-user-token`) | Keep the current `GET /api/0/`, scoped authentication evidence, identity analysis, and explicitly supplied `SENTRY_BASE_URL` behavior. Require API version `0` plus string scopes on HTTP 200. An anonymous request returned a public HTTP 200 with `auth: null`. A synthetic legacy or personal token returned HTTP 401 `Invalid token` and a synthetic organization token returned HTTP 401 `Invalid org token`. Only vendor-defined authentication failures are inactive. Generic HTTP 401, permissions, and other unexpected replies are inconclusive. The US and DE regional cloud hosts both returned HTTP 404 for this control endpoint, so the normal destination remains the global Sentry API. [Current credentials](https://docs.sentry.io/api/users/retrieve-the-current-credentials/), [CLI request](https://github.com/getsentry/sentry-cli/blob/5e91aca685e6f680e13aa4b311007c1d94f51cef/src/api.rs#L563-L567), [CLI response](https://github.com/getsentry/sentry-cli/blob/5e91aca685e6f680e13aa4b311007c1d94f51cef/src/api.rs#L2295-L2313), [BSD-3-Clause](https://github.com/getsentry/sentry-cli/blob/5e91aca685e6f680e13aa4b311007c1d94f51cef/LICENSE). |
| ElevenLabs (`elevenlabs-api-key`) | Preserve `GET /v1/user`, `xi-api-key` and the existing user/workspace identity analysis. The pinned program recognized only HTTP 401 `invalid_api_key`, but the live endpoint returned HTTP 400 with `detail.code` and `detail.status` both `invalid_api_key` for a well-shaped synthetic key. Accept those exact signals on either 400 or 401. The anonymous HTTP 401 `needs_authorization`, permission errors, and IP restrictions remain inconclusive. [Get user](https://elevenlabs.io/docs/api-reference/user/get), [provider authentication errors](https://elevenlabs.io/docs/help-center/technical/api-error-code-400-or-401), [API key restrictions](https://elevenlabs.io/docs/api-reference/authentication). |
| AssemblyAI (`assemblyai-api-key`) | Sends the key in `Authorization` to `GET https://api.assemblyai.com/v2/transcript?limit=1`. HTTP 200 requires a transcript array and page result count. The explicit missing-or-invalid-token 401 and disabled-or-deleted-key 409 mean inactive. Other 409 responses remain inconclusive. The US endpoint returns at most one metadata entry. Delete the exact key in the dashboard. [List transcripts](https://www.assemblyai.com/docs/pre-recorded-audio/api-reference/transcripts/list), [deleted-key error](https://www.assemblyai.com/changelog#deleted-api-key-error-fix), [key management](https://www.assemblyai.com/docs/account-management#api-keys). |
| Deepgram (`deepgram-api-key`) | `GET https://api.deepgram.com/v1/projects` with `Authorization: Token …` and require HTTP 200 and the project list shape. Live anonymous and synthetic-key probes returned HTTP 401 with `category: UNAUTHORIZED` and `message: Authentication failed.`. `GET /v1/models` returned HTTP 200 even with no key, so it cannot establish authentication. Project permission failures remain inconclusive. The first-party Deepgram cloud destination is fixed. [List projects](https://developers.deepgram.com/reference/manage/projects/list), [self-hosted licensing keys](https://developers.deepgram.com/docs/self-hosted-self-service-tutorial). |
| Greptile (`greptile-api-key`) | `GET https://api.greptile.com/v1/me` with a bearer key, from the official CLI's key validation flow. Accept HTTP 200 only with subject, email, and memberships matching the CLI schema. A live synthetic key returned HTTP 401 `Invalid API key`. The anonymous request returned a JSON-RPC error and the legacy `GET /v2/repositories` returned HTTP 404. As the same credential type is used for self-hosted deployments, explicit `--var GREPTILE_API_BASE_URL=https://api.greptile.com` selects cloud validation. By default scans retain the detection without an outbound request. Workspace or account data is not included in output. [Greptile CLI auth and whoami](https://www.greptile.com/docs/code-review/greptile-cli#sign-in), [vendor CLI 3.8.0 source revision](https://github.com/greptileai/cli/tree/7ecf571512567faf3cf496775ee131468a45c03a), [published source artifact (MIT)](https://registry.npmjs.org/greptile/-/greptile-3.8.0.tgz) (`package/dist/greptile.js`, npm integrity `sha512-niUbKwmBFzxdrBevOqf/0g+Tgg3DFwy38DnjranVCCv01bTKTIuSopeO5L8bpl0ycNegIa7lZsQYBHMFBGYFBg==`). |
| PlanetScale (`planetscale-oauth-token`) | Use the bearer OAuth token at `GET https://api.planetscale.com/v1/user`. The spec requires `read_user` scope and documents string `id` and `display_name`. A synthetic OAuth token returned HTTP 401 `invalid_token` and `state: unauthorized`. The anonymous response had a different shape. Insufficient scopes remain inconclusive. [API authentication](https://planetscale.com/docs/api/reference/getting-started-with-planetscale-api), [official OpenAPI spec](https://api.planetscale.com/v1/openapi-spec). |
| Linear (`linear-client-secret`) | Keep detection. The documented OAuth exchanges require the corresponding client ID and a grant, and successful client-credentials exchange issues a 30-day workspace access token. The client secret is not a GraphQL API key. There is no documented read-only secret verification in the reviewed developer API. [Linear OAuth documentation](https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens). |

The current CLI loaded the exact staged expressions as temporary rule files. Local checks asserted
GET paths, headers, success and unauthenticated/malformed/restricted/rate-limited outcomes, and no
redirect follow-up. See the
[overlay provenance](../../crates/kingfisher-rules/data/imported-rules-capabilities.md#provider-validation-provenance)
for the upstream source contracts.

### ElevenLabs credential self-disable

The vendor documents a distinct self-disable policy and action. `POST
https://api.elevenlabs.io/v1/workspaces/api-keys/disable?api_key_name=self` sends the exact
candidate in `xi-api-key` and uses the literal `self` selector. This needs no management
credential, name lookup, or separate key ID. The action is available only when the workspace
and key permit holder-initiated disabling. The endpoint documents HTTP 200 as completion and
the OpenAPI schema leaves the JSON response unconstrained. Kingfisher confirms a 200 with an
empty body, an empty JSON object, or an explicit JSON success flag without error fields.
[Disable API key](https://elevenlabs.io/docs/api-reference/api-keys/disable),
[scope and policy](https://elevenlabs.io/docs/overview/administration/workspaces/api-keys#self-disabling-a-key),
[vendor OpenAPI](https://api.elevenlabs.io/openapi.json).

A loopback test asserted that the shape guard blocks incorrect candidates before any request,
a caller-supplied selector cannot change `self`, and the one submitted POST uses only the
exact candidate in its auth header and no body. The same mock confirmed HTTP 200 completion
and inconclusive 202, 403, 429, redirect, HTML, and malformed or failure-shaped HTTP 200
responses. The request was never repeated. On December 1, 2026, the live self-disable action returned
HTTP 200 for a Free-plan key. The revoke command left that response unconfirmed. The follow-up
validation returned `verified_inactive` (HTTP 401) before the key's expiration. The live test
retained the status and classification.
