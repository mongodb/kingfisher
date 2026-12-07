# AI and developer-infrastructure provider rules (bundled by default)

These first-party rules are **bundled into Kingfisher's default built-in catalog** under the
`kingfisher.*` namespace — no `--rules-path` flag is needed. They cover OpenCode Console and Go,
TypeSafe Jev, Meta Model API, Higgsfield, and Azure OpenAI for
[issue #590](https://github.com/mongodb/kingfisher/issues/590) and Venice.ai for
[issue #588](https://github.com/mongodb/kingfisher/issues/588), along with Fireworks AI, Novita AI,
Runway, Luma Agents, Browserbase, E2B, Exa, Firecrawl, and additional AI SaaS, compute, database,
workflow, and developer infrastructure providers (43 provider rule files, 91 rules: 74 visible
detectors and 17 hidden helpers; 52 with live validation and 3 with direct revocation).

See the [coverage audit](COVERAGE.md) for the broader compute, inference, database,
workflow, developer infrastructure, and enterprise credential inventory and remaining gaps.
The [provider selection map](PROVIDER_SELECTION.md) records why each provider is in the catalog.

Remove each first-party rule and its helpers once the pinned Betterleaks catalog provides equivalent
detection and validation. Verify equivalence against the rule examples before retiring it.

After editing any YAML file in this directory, regenerate the embedded rule bundle with
`python3 scripts/update-rule-bundle.py` so `crates/kingfisher-rules/generated/builtin-rules.gz`,
`crates/kingfisher-rules/generated/rules/kingfisher.yml`, `provenance.json`, and the generated docs
stay in sync.

The prepared Betterleaks bundle already contains `betterleaks.anthropic-oauth-access-token`
and `betterleaks.anthropic-oauth-refresh-token`. All 620 bundled rules (Betterleaks, Veles,
and Kingfisher first-party rules) load automatically without `--rules-path`:

```sh
kingfisher rules check --no-update-check

kingfisher scan ./path/to/scan --no-validate --redact --format toon --no-update-check
```

To check only the 43 source files in this directory during local rule authoring:

```sh
kingfisher rules check --rules-path ./custom-rules/llm-providers \
  --load-builtins=false --warnings-as-errors --no-update-check
```

Drop `--no-validate` to perform the rules' read-only credential checks against the vendor
endpoints documented in [PROVENANCE.md](PROVENANCE.md).

E2B and Firecrawl support self-hosted deployments. Their rules detect keys independently
of the deployment and validate only when the same file explicitly configures the first-party
cloud API URL. Use direct validation with `--var API_URL=<official-cloud-origin>` when
you know the key belongs to the hosted service and the configuration omits that default.
The [coverage audit](COVERAGE.md#implemented-and-remaining-coverage) lists other rules that
require explicit routing. The [provider notes](PROVENANCE.md) give their variable names.

Use the current checkout's debug build for the loopback checks. Set `KINGFISHER_BIN`
to test with a different development binary.

```sh
cargo build --locked -p kingfisher-bin
python3 -B -m unittest discover -s custom-rules/llm-providers/tests -v
```
