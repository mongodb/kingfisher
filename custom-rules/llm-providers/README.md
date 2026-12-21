# AI and developer-infrastructure provider rules (bundled by default)

These first-party rules ship in the default catalog
under `kingfisher.*`. Scans load them without `--rules-path`. For a private
rule, follow [the instructions for rule authors and agents](../../docs/RULES.md#ask-an-agent-to-add-a-rule)
and save your file in a separate directory.

The bundle covers OpenCode Console and Go, TypeSafe Jev, Meta Model API, Higgsfield, and Azure OpenAI for
[issue #590](https://github.com/mongodb/kingfisher/issues/590) and Venice.ai for
[issue #588](https://github.com/mongodb/kingfisher/issues/588), along with Fireworks AI, Novita AI,
Runway, Luma Agents, Browserbase, Exa, and additional AI SaaS, compute, database,
workflow, and developer infrastructure providers (38 provider rule files, 78 rules: 63 visible
detectors and 15 hidden helpers; 46 with live validation, 29 with Betterleaks v2 `analyze`
programs, and 3 with direct revocation).

See the [coverage audit](COVERAGE.md) for the broader compute, inference, database,
workflow, developer infrastructure, and enterprise credential inventory and remaining gaps.
The [provider selection map](PROVIDER_SELECTION.md) records why each provider is in the catalog.

Use only the pinned Betterleaks rules for providers it covers, even if they detect fewer
formats or have different validation. Remove the first-party rules and unused helpers.
Check existing examples and document missed formats and validation changes.

From the repository root, regenerate the bundle after editing provider YAML or
[its provenance](PROVENANCE.md) with
`python3 scripts/update-rule-bundle.py` so `crates/kingfisher-rules/generated/builtin-rules.gz`,
`crates/kingfisher-rules/generated/rules/kingfisher.yml`, `provenance.json`, and the generated docs
stay in sync.

The bundled catalog already includes `betterleaks.anthropic-oauth-access-token` and
`betterleaks.anthropic-oauth-refresh-token`. Inspect all 603 bundled rules without
`--rules-path`. A scan at the default medium confidence selects 601 of them:

```sh
kingfisher rules list --no-update-check
kingfisher rules check --no-update-check

kingfisher scan ./path/to/scan --no-validate --redact --format toon --no-update-check
```

To check only the source files in this directory during local rule authoring:

```sh
kingfisher rules check --rules-path ./custom-rules/llm-providers \
  --load-builtins=false --warnings-as-errors --no-update-check
```

The detection-only scan uses the default rule selection. To isolate this pack, add
`--rules-path ./custom-rules/llm-providers --load-builtins=false` to the scan.
Remove `--no-validate` only when authorized to send credentials to the
[vendor endpoints](PROVENANCE.md).

Use the current checkout's debug build for the loopback checks. Set `KINGFISHER_BIN`
to test with a different development binary.

```sh
cargo build --locked -p kingfisher-bin
python3 -B -m unittest discover -s custom-rules/llm-providers/tests -v
```
