# Access-map provider guidance

Applies to `src/access_map/`. Read [the blast-radius guide](../../docs/BLAST_RADIUS.md)
for the public input formats, evidence model, and coverage limits.

## Behavior

- Keep mapping read-only. Use identity and metadata calls. Avoid probes that
  could write data, deliver messages, or trigger workflows.
- Preserve the credential's approved destination. Never redirect credentials to
  another origin or expand regional/project scope without explicit selection.
- Bound requests and pagination. Keep useful partial results when another
  permission is denied, and record the limitation. Missing data does not prove
  a lack of access.
- Distinguish observed API results, policy grants, and inferred role paths.
  Preserve finding fingerprints, avoid exporting credential-bearing URLs or
  response bodies, and keep recoverable diagnostics at `DEBUG`.

## Wiring

1. Keep provider API logic in its own module. Shared types and dispatch live
   in `src/access_map.rs`, risk and coverage in `assessment.rs`, and standalone
   HTML rendering in `report.rs`.
2. Populate `AccessMapResult` with identity, roles, permissions, resources,
   severity, recommendations, risk notes, and applicable provider metadata.
3. For standalone file input, update `AccessMapProvider`, aliases, and
   `ACCESS_MAP_PROVIDER_NAMES` in `src/cli/commands/access_map.rs`, plus the
   dispatch in `src/access_map.rs`. The public options are in
   `src/cli/commands/blast_radius.rs`.
4. For scan-time and direct rule mapping, check `AccessMapRequest`,
   `AccessMapCollector` in `src/scanner/validation.rs`, and
   `src/direct_access_map.rs`. Keep Betterleaks mappings in
   `crates/kingfisher-rules/data/imported-rules-capabilities.yml`. Follow
   [the rules guidance](../../crates/kingfisher-rules/AGENTS.md) for changes
   to handlers, component bindings, or generated data.
5. Update the provider guide, README, and relevant examples. Distinguish
   standalone support from the subset of rules eligible for automatic mapping.

## Testing

Use synthetic credentials and local mocks. Test denied permissions, partial
results, scope limits, severity, redaction, and fingerprint association. Run
the relevant provider tests and, for CLI output changes,
`cargo test --locked -p kingfisher-bin --test cli_access_map_output`.
