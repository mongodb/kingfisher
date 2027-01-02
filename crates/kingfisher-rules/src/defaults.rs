//! Betterleaks, Veles, and rare first-party rules embedded in the kingfisher-rules crate.

use std::{io::Read, path::PathBuf, sync::OnceLock};

use anyhow::{Context, Result, anyhow, bail};
use lzma_rust2::XzReader;

use crate::rule::Confidence;
use crate::rules::Rules;

/// Source revisions, input hashes, and rule provenance for the embedded catalog.
pub const BUILTIN_RULE_PROVENANCE: &str = include_str!("../generated/provenance.json");

const BUNDLE_MAGIC: &[u8] = b"KFRULES\x01";
const RULES_ASSETS_XZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rules-assets.xz"));

pub(crate) const ASSET_BUILTIN_RULES: usize = 0;
pub(crate) const ASSET_LEGACY_ALIASES: usize = 1;
pub(crate) const ASSET_BIP39_ENGLISH: usize = 2;
pub(crate) const ASSET_BETTERLEAKS_TOML: usize = 3;

pub(crate) fn read_rules_asset(slot: usize) -> Result<Vec<u8>> {
    let mut slice = RULES_ASSETS_XZ;
    let mut reader = XzReader::new(&mut slice as &mut dyn Read, true);
    for index in 0..=slot {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).context("truncated embedded rules asset length")?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if index == slot {
            let mut out = vec![0u8; len];
            reader.read_exact(&mut out).context("truncated embedded rules asset payload")?;
            return Ok(out);
        }
        let skipped = std::io::copy(&mut reader.by_ref().take(len as u64), &mut std::io::sink())
            .context("failed to skip embedded rules asset frame")?;
        if skipped != len as u64 {
            bail!("truncated embedded rules asset frame {index}");
        }
    }
    unreachable!()
}

type BuiltinRuleFiles = Vec<(PathBuf, Vec<u8>)>;
type CachedBuiltinRuleFiles = Result<BuiltinRuleFiles, String>;

static BUILTIN_RULE_FILES: OnceLock<CachedBuiltinRuleFiles> = OnceLock::new();

/// Return the generated snapshot entries containing the embedded built-in rules.
///
/// The returned paths are relative to the bundled rules directory. Any hoisted
/// `betterleaks_global_filter` / `betterleaks_filter_suffixes` metadata in the compact
/// bundle is expanded back onto each rule so standalone parsers see complete rule filters.
pub fn get_builtin_rule_files() -> Result<Vec<(PathBuf, Vec<u8>)>> {
    builtin_rule_files()?
        .iter()
        .map(|(path, bytes)| Ok((path.clone(), expand_hoisted_rule_file_json(bytes)?)))
        .collect()
}

fn expand_hoisted_rule_file_json(bytes: &[u8]) -> Result<Vec<u8>> {
    const HOIST_KEY: &[u8] = b"betterleaks_global_filter";
    if !bytes.windows(HOIST_KEY.len()).any(|w| w == HOIST_KEY) {
        return Ok(bytes.to_vec());
    }
    let mut doc: serde_json::Value =
        serde_json::from_slice(bytes).context("failed to parse embedded rule file JSON")?;
    if let Some(root) = doc.as_object_mut()
        && let Some(global_filter) = root.remove("betterleaks_global_filter")
    {
        let skip_ids: std::collections::HashSet<String> = root
            .remove("betterleaks_skip_global_filter")
            .and_then(|v| match v {
                serde_json::Value::Array(arr) => {
                    let mut set = std::collections::HashSet::new();
                    for item in arr {
                        set.insert(item.as_str()?.to_owned());
                    }
                    Some(set)
                }
                _ => None,
            })
            .unwrap_or_default();
        let mut suffixes: serde_json::Map<String, serde_json::Value> = root
            .remove("betterleaks_filter_suffixes")
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(rules) = root.get_mut("rules").and_then(serde_json::Value::as_array_mut) {
            for rule in rules {
                let Some(rule_obj) = rule.as_object_mut() else {
                    continue;
                };
                let Some(id) =
                    rule_obj.get("id").and_then(serde_json::Value::as_str).map(str::to_owned)
                else {
                    continue;
                };
                if skip_ids.contains(&id) {
                    continue;
                }
                let mut combined = match rule_obj.remove("betterleaks_filter") {
                    Some(rule_filter) => serde_json::json!({
                        "kind": "binary",
                        "operator": "||",
                        "left": global_filter.clone(),
                        "right": rule_filter,
                    }),
                    None => global_filter.clone(),
                };
                if let Some(suffix) = suffixes.remove(&id) {
                    combined = serde_json::json!({
                        "kind": "binary",
                        "operator": "||",
                        "left": combined,
                        "right": suffix,
                    });
                }
                rule_obj.insert("betterleaks_filter".into(), combined);
            }
        }
    }
    serde_json::to_vec(&doc).context("failed to serialize expanded rule file JSON")
}

fn builtin_rule_files() -> Result<&'static [(PathBuf, Vec<u8>)]> {
    BUILTIN_RULE_FILES
        .get_or_init(|| load_rule_files().map_err(|err| format!("{err:#}")))
        .as_deref()
        .map_err(|err| anyhow!("failed to load embedded builtin rules: {err}"))
}

/// Compatibility alias for [`get_builtin_rule_files`].
pub fn get_betterleaks_rule_files() -> Result<Vec<(PathBuf, Vec<u8>)>> {
    get_builtin_rule_files()
}

fn load_rule_files() -> Result<BuiltinRuleFiles> {
    let decoded = read_rules_asset(ASSET_BUILTIN_RULES)
        .context("failed to decompress embedded rule bundle")?;

    let mut cursor = BundleCursor::new(&decoded);
    if cursor.take(BUNDLE_MAGIC.len())? != BUNDLE_MAGIC {
        bail!("embedded rule bundle has an invalid header");
    }

    let mut files = Vec::new();
    loop {
        let path_len = usize::try_from(cursor.u32()?)
            .map_err(|_| anyhow!("embedded rule path length exceeds platform limits"))?;
        if path_len == 0 {
            break;
        }
        let contents_len = usize::try_from(cursor.u64()?)
            .map_err(|_| anyhow!("embedded rule contents length exceeds platform limits"))?;
        let path = std::str::from_utf8(cursor.take(path_len)?)
            .context("embedded rule bundle contains a non-UTF-8 path")?;
        files.push((PathBuf::from(path), cursor.take(contents_len)?.to_vec()));
    }
    if !cursor.is_empty() {
        bail!("embedded rule bundle has trailing data");
    }
    Ok(files)
}

/// Load Kingfisher's built-in rule catalog.
///
/// The catalog combines upstream Betterleaks and Veles detectors with rare first-party rules.
/// This loads all rules that meet or exceed the given confidence level.
/// If no confidence is specified, defaults to `Confidence::Medium`.
pub fn get_builtin_rules(confidence: Option<Confidence>) -> Result<Rules> {
    let confidence = confidence.unwrap_or(Confidence::Medium);
    let files = builtin_rule_files()?;
    Rules::from_paths_and_contents(
        files.iter().map(|(path, contents)| (path.as_path(), contents.as_slice())),
        confidence,
    )
}

/// Compatibility alias for [`get_builtin_rules`].
pub fn get_betterleaks_rules(confidence: Option<Confidence>) -> Result<Rules> {
    get_builtin_rules(confidence)
}

struct BundleCursor<'a> {
    remaining: &'a [u8],
}

impl<'a> BundleCursor<'a> {
    fn new(contents: &'a [u8]) -> Self {
        Self { remaining: contents }
    }

    fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        if self.remaining.len() < length {
            bail!("embedded rule bundle is truncated");
        }
        let (result, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(result)
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("slice length is checked");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("slice length is checked");
        Ok(u64::from_le_bytes(bytes))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        BetterleaksAccessMapHandler, EthereumValidation, Revocation, TlsMode, Validation,
        betterleaks_filter::{BetterleaksFilterContext, evaluate_filter},
    };

    fn filter_discards(
        rule: &crate::RuleSyntax,
        path: &str,
        secret: &str,
        full_match: &str,
        captures: &[(&str, &str)],
    ) -> bool {
        evaluate_filter(
            rule.betterleaks_filter.as_ref().expect("rule should have a filter"),
            &BetterleaksFilterContext {
                attributes: None,
                path,
                secret,
                full_match,
                line: full_match,
                fragment_raw: full_match,
                match_start_idx: 0,
                match_end_idx: full_match.len(),
                match_line_start_idx: 0,
                match_line_end_idx: full_match.len(),
                rule_id: &rule.id,
                description: &rule.name,
                captures: captures
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                    .collect(),
            },
        )
        .unwrap()
        .discard
    }

    #[test]
    fn generic_api_key_requires_explicit_low_confidence_selection() {
        let id = "betterleaks.generic-api-key";
        let low = get_builtin_rules(Some(Confidence::Low)).unwrap();
        assert_eq!(low.rules[id].confidence, Confidence::Low);
        for minimum in [None, Some(Confidence::Medium), Some(Confidence::High)] {
            let selected = get_builtin_rules(minimum).unwrap();
            assert!(!selected.rules.contains_key(id), "generic API key selected at {minimum:?}");
        }
        let defaults = get_builtin_rules(None).unwrap();
        assert_eq!(
            defaults.rules["betterleaks.generic-credential-uri"].confidence,
            Confidence::Medium
        );
    }

    #[test]
    fn brave_search_api_key_requires_explicit_low_confidence_selection() {
        let id = "betterleaks.brave-search-api-key";
        let low = get_builtin_rules(Some(Confidence::Low)).unwrap();
        assert_eq!(low.rules[id].confidence, Confidence::Low);
        for minimum in [None, Some(Confidence::Medium), Some(Confidence::High)] {
            let selected = get_builtin_rules(minimum).unwrap();
            assert!(
                !selected.rules.contains_key(id),
                "Brave Search API key selected at {minimum:?}"
            );
        }
    }

    #[test]
    fn builtin_filters_have_no_confidence_changing_calls_or_unused_uri_bindings() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        for rule in rules.rules.values() {
            let filter = serde_json::to_string(&rule.betterleaks_filter).unwrap();
            assert!(!filter.contains("setConfidence"), "legacy confidence helper in {}", rule.id);
        }
        assert_eq!(rules.rules["betterleaks.generic-api-key"].confidence, Confidence::Low);
        assert_eq!(
            rules.rules["betterleaks.generic-credential-uri"].confidence,
            Confidence::Medium
        );
        let uri = &rules.rules["betterleaks.generic-credential-uri"];
        let filter = serde_json::to_string(uri.betterleaks_filter.as_ref().unwrap()).unwrap();
        for name in [
            "level",
            "isExampleValue",
            "isSyntheticCredentialTuple",
            "isTestOrDocumentationSource",
            "hasLowConfidenceHost",
        ] {
            let identifier = serde_json::to_string(&crate::BetterleaksExpr::Identifier {
                value: name.to_string(),
            })
            .unwrap();
            assert!(!filter.contains(&identifier), "unused URI reference {name}");
            assert!(!filter.contains(&format!(r#""name":"{name}""#)), "unused URI binding {name}");
        }
    }

    #[test]
    fn placeholder_private_keys_and_mongodb_passwords_are_filtered() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let key_rule = &rules.rules["betterleaks.private-key"];
        for body in [
            "",
            "\nPRIVATE_KEY\n",
            r#"\n"
              + "PRIVATE_KEY\n"
              + ""#,
            "\nYWJjZA==\n",
            "\nfoo\nbar\nfoobar\nbarfoo\n",
            // A long, correctly encoded body is not necessarily a key.
            "\neHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4\n",
        ] {
            let pem = format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----");
            assert!(filter_discards(key_rule, "fixture.java", &pem, &pem, &[]), "{pem}");
        }
        let numbered = (1..=96)
            .map(|index| {
                format!("   {index}{}\n", ["foo", "bar", "foobar", "barfoo"][(index - 1) % 4])
            })
            .collect::<String>();
        let pem =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{numbered}-----END RSA PRIVATE KEY-----");
        assert!(filter_discards(key_rule, "ini_test.go", &pem, &pem, &[]));
        // A compact, synthetic Ed25519 PKCS#8 key must survive structural filtering.
        let body = "MC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
        for body in [
            body.to_string(),
            body.as_bytes()
                .chunks(16)
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect::<Vec<_>>()
                .join("\n"),
        ] {
            let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----");
            assert!(!filter_discards(key_rule, "fixture.pem", &pem, &pem, &[]), "{pem}");
            for prefix in ["# ", "+", " * ", "> ", "// ", "; "] {
                let represented = pem.replace('\n', &format!("\n{prefix}"));
                assert!(
                    !filter_discards(key_rule, "fixture.pem", &represented, &represented, &[]),
                    "{prefix}"
                );
            }
        }
        // Marker-only source wrappers have no plausible encoded key payload.
        let opaque = r#"-----BEGIN PRIVATE KEY-----", "begin key marker"),
            Pair.of(expectedKeyString, "private key pem"),
            Pair.of("-----END PRIVATE KEY-----"#;
        assert!(filter_discards(key_rule, "fixture.java", opaque, opaque, &[]));
        // The same source wrapper must retain actual serialized key material.
        let with_material = opaque.replace("expectedKeyString", &format!("\"{body}\""));
        assert!(!filter_discards(key_rule, "fixture.java", &with_material, &with_material, &[]));
        let mongo = &rules.rules["betterleaks.mongodb-connection-string"];
        for password in [
            "$(AWS_SECRET_ACCESS_KEY)",
            "$(MONGODB_PASSWORD)",
            "${MONGODB_PASSWORD}",
            "$MONGODB_PASSWORD",
            "{{ MONGODB_PASSWORD }}",
        ] {
            let uri = format!("mongodb+srv://$(MONGODB_USERNAME):{password}@cluster.invalid/db"); // kingfisher:ignore (synthetic MongoDB URI fixture)
            assert!(filter_discards(mongo, "fixture.yml", &uri, &uri, &[]), "{uri}");
        }
        for uri in [
            "mongodb://$(MONGODB_USERNAME):r4nd0mLiteralSecret@cluster.invalid/db", // kingfisher:ignore (synthetic MongoDB URI fixture)
            "mongodb://alice:r4nd0mLiteralSecret@$(MONGODB_HOST)/db",
            "mongodb://alice:literal$(suffix)@cluster.invalid/db", // kingfisher:ignore (synthetic MongoDB URI fixture)
            "mongodb://alice:dollar%24literal@cluster.invalid/db", // kingfisher:ignore (synthetic MongoDB URI fixture)
        ] {
            assert!(!filter_discards(mongo, "fixture.yml", uri, uri, &[]), "{uri}");
        }
        // Compile both overlay regexes with the production rule database filter engine.
        let mut selected = Rules::new();
        for rule in [key_rule, mongo] {
            selected.rules.insert(rule.id.clone(), rule.clone());
        }
        crate::RulesDatabase::from_rule_collection(selected).unwrap();
    }

    #[test]
    fn bare_provider_rules_detect_extracted_tokens_and_compile() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let cases = [
            ("deepseek-api-key", format!("sk-{}", "0123456789abcdef".repeat(2))),
            ("kimi-api-key", format!("sk-{}", "AbcD0123_-xy".repeat(4))),
            ("zai-api-key", format!("{}.AbcD0123efGH4567", "0123456789abcdef".repeat(2))),
            ("voyageai-api-key", format!("pa-{}QrstUv9", "AbcD0123_-xy".repeat(3))),
        ];
        let mut selected = Rules::new();
        for (id, token) in &cases {
            let rule = &rules.rules[&format!("betterleaks.{id}")];
            let regex =
                regex::bytes::RegexBuilder::new(&rule.pattern).unicode(false).build().unwrap();
            for input in
                [token.clone(), format!("VAR_0000 = \"{token}\""), format!("{token} # provider")]
            {
                let captures =
                    regex.captures(input.as_bytes()).unwrap_or_else(|| panic!("{id}: {input}"));
                assert_eq!(captures.get(1).unwrap().as_bytes(), token.as_bytes());
            }
            for input in [
                format!("x{token}"),
                format!("_{token}"),
                format!("-{token}"),
                format!("{token}x"),
                format!("{token}_"),
            ] {
                assert!(!regex.is_match(input.as_bytes()), "{id}: {input}");
            }
            assert!(matches!(rule.validation, Some(Validation::Betterleaks(_))));
            assert!(!filter_discards(rule, "fixture.txt", token, token, &[]), "{id}");
            selected.rules.insert(rule.id.clone(), rule.clone());
        }
        let db = crate::RulesDatabase::from_rule_collection(selected).unwrap();
        for (id, token) in cases {
            let input = format!("{token}\n{token}");
            let bytes = input.as_bytes();
            let (regions, _) = db.gate().scan_regions(bytes, |_| true);
            let mut hits = 0;
            for (index, search) in regions {
                if db.get_rule(index).unwrap().id() != format!("betterleaks.{id}") {
                    continue;
                }
                let re = db.matcher(index).unwrap();
                let mut caps = re.captures();
                let mut scratch = re.scratch(false);
                match search {
                    crate::gate::Search::Starts(starts) => {
                        for at in starts {
                            if re.search_range_using(
                                bytes,
                                at..bytes.len(),
                                true,
                                &mut caps,
                                &mut scratch,
                            ) {
                                let g = caps.get_group(1).unwrap();
                                assert_eq!(&bytes[g.start..g.end], token.as_bytes());
                                hits += 1;
                            }
                        }
                    }
                    crate::gate::Search::Windows(windows) => {
                        for range in windows {
                            let mut at = range.start;
                            while at <= range.end
                                && re.search_range_using(
                                    bytes,
                                    at..range.end,
                                    false,
                                    &mut caps,
                                    &mut scratch,
                                )
                            {
                                let m = caps.get_group(0).unwrap();
                                if m.end == range.end && range.end < bytes.len() {
                                    break;
                                }
                                let g = caps.get_group(1).unwrap();
                                assert_eq!(&bytes[g.start..g.end], token.as_bytes());
                                hits += 1;
                                at = if g.end > m.start && g.end < m.end {
                                    g.end
                                } else {
                                    m.end.max(at + 1)
                                };
                            }
                        }
                    }
                }
            }
            assert!(hits >= 2, "{id}: missing adjacent bare tokens");
        }
    }

    #[test]
    fn box_client_tokens_are_filtered_case_insensitively() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let rule = &rules.rules["betterleaks.box-api-access-token"];
        let token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY";
        assert!(filter_discards(
            rule,
            "fixture.env",
            token,
            &format!("BOX_CLIENT_TOKEN={token}"),
            &[]
        ));
        assert!(!filter_discards(
            rule,
            "fixture.env",
            token,
            &format!("BOX_API_TOKEN={token}"),
            &[]
        ));
    }

    #[test]
    fn refreshed_betterleaks_formats_detect_and_compile() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let cases = [
            ("bitbucket-data-center-token", format!("BBDC-{}", "Ab3D+eF/9gHk2mNp".repeat(2))),
            ("cloudflare-api-key.2", format!("cfut_{}deadbeef", "Ab3DeF9gHk".repeat(4))),
            ("cloudflare-api-key.2", format!("cfat_{}deadbeef", "Ab3DeF9gHk".repeat(4))),
            (
                "tableau-personal-access-token.1",
                format!("+{}==:{}", "aB3dE5fG7hJ9kL2mN4pQ6", "aB3dE5fG7hJ9kL2m".repeat(2)),
            ),
            (
                "tableau-personal-access-token.1",
                format!("/{}==:{}", "aB3dE5fG7hJ9kL2mN4pQ6", "aB3dE5fG7hJ9kL2m".repeat(2)),
            ),
        ];
        let mut selected = Rules::new();
        for (id, token) in &cases {
            let rule = &rules.rules[&format!("betterleaks.{id}")];
            let regex = rule.as_regex().unwrap();
            for input in [token.clone(), format!("TOKEN=\"{token}\"")] {
                let captures = regex.captures(input.as_bytes()).unwrap();
                assert_eq!(captures.get(1).unwrap().as_bytes(), token.as_bytes(), "{id}");
                assert!(!filter_discards(rule, "fixture.txt", token, &input, &[]), "{id}");
            }
            for input in [format!("x{token}"), format!("{token}x")] {
                // Bitbucket's upstream format intentionally allows variable-length tokens.
                if *id != "bitbucket-data-center-token" || input.starts_with('x') {
                    assert!(!regex.is_match(input.as_bytes()), "{id}: {input}");
                }
            }
            selected.rules.insert(rule.id.clone(), rule.clone());
        }
        let cf = &rules.rules["betterleaks.cloudflare-api-key.2"];
        assert!(matches!(cf.validation, Some(Validation::Betterleaks(_))));
        let account = cf.depends_on_rule.first().unwrap().as_ref().unwrap();
        assert_eq!(account.rule_id, "betterleaks.cloudflare-account-id.1");
        assert!(account.optional);
        assert_eq!(account.within.as_deref(), Some("5L"));
        assert!(!rules.rules[&account.rule_id].visible);
        assert!(!rules.rules.contains_key("betterleaks.cloudflare-api-key"));

        let db = crate::RulesDatabase::from_rule_collection(selected).unwrap();
        for (id, token) in cases {
            let full_id = format!("betterleaks.{id}");
            let rule = db.get_rule_by_text_id(&full_id).unwrap();
            let input = match rule.syntax().keywords.first() {
                Some(keyword) => format!("{keyword} {token}"),
                None => token.clone(),
            };
            let bytes = input.as_bytes();
            let (regions, _) = db.gate().scan_regions(bytes, |_| true);
            let mut found = false;
            for (index, search) in regions {
                if db.get_rule(index).unwrap().id() != full_id {
                    continue;
                }
                let re = db.matcher(index).unwrap();
                let mut caps = re.captures();
                let mut scratch = re.scratch(false);
                let hit = match search {
                    crate::gate::Search::Starts(starts) => starts.into_iter().any(|at| {
                        re.search_range_using(bytes, at..bytes.len(), true, &mut caps, &mut scratch)
                    }),
                    crate::gate::Search::Windows(windows) => windows.into_iter().any(|range| {
                        re.search_range_using(bytes, range, false, &mut caps, &mut scratch)
                    }),
                };
                if hit {
                    let g = caps.get_group(1).unwrap();
                    assert_eq!(&bytes[g.start..g.end], token.as_bytes());
                    found = true;
                }
            }
            assert!(found, "{id}: pure-Rust gate did not detect {token}");
        }
    }

    #[test]
    fn betterleaks_rc5_detectors_detect_and_compile() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let base32 = "abcdefghijklmnopqrstuvwxyz234567";
        let tailscale_secret = "Ab3DeF9gHk2mNp6Qr8St0Vw1Xy4Za7Bc";
        let cases = [
            (
                "labelbox-api-key",
                format!("lbx_{}A", "Ab3DeF9gHk2mNp".repeat(3)),
                "lbx_Ab3DeF9gHk2mNp",
            ),
            (
                "labelbox-recursion-api-key",
                format!("rma_{}A", "Ab3DeF9gHk2mNp".repeat(3)),
                "rma_Ab3DeF9gHk2mNp",
            ),
            (
                "nuget-api-key",
                format!("oy2a{}q{}e", &base32[..15], &base32[..25]),
                "oy2qabcdefghijklmnopabcdefghijklmnopqrstuvwxye",
            ),
            (
                "tailscale-auth-key",
                format!("tskey-auth-kA1b2C3d4CNTRL-{tailscale_secret}"),
                "tskey-auth-kA1b2C3d4CNTRL-short",
            ),
            (
                "tailscale-key",
                format!("tskey-kA1b2C3d4CNTRL-{tailscale_secret}"),
                "tskey-kA1b2C3d4CNTRL-short",
            ),
            (
                "tailscale-oauth-client-secret",
                format!("tskey-client-kA1b2C3d4CNTRL-{tailscale_secret}"),
                "tskey-client-kA1b2C3d4CNTRL-short",
            ),
            (
                "tailscale-scim-key",
                format!("tskey-scim-A1b2C3d4E5f6-{tailscale_secret}"),
                "tskey-scim-A1b2C3d4E5f6-short",
            ),
            (
                "tailscale-webhook-secret",
                format!("tskey-webhook-kA1b2C3d4CNTRL-{tailscale_secret}"),
                "tskey-webhook-kA1b2C3d4CNTRL-short",
            ),
        ];
        let mut selected = Rules::new();
        for (id, token, negative) in &cases {
            let rule = &rules.rules[&format!("betterleaks.{id}")];
            assert!(rule.visible, "{id}");
            assert!(!rule.betterleaks_path_only, "{id}");
            assert!(matches!(rule.validation, Some(Validation::Betterleaks(_))), "{id}");
            // Upstream's omitted/zero valueGroup selects the first non-empty capture.
            assert_eq!(rule.betterleaks_secret_group, Some(0), "{id}");
            let regex = rule.as_regex().unwrap();
            assert_eq!(regex.captures_len(), 2, "{id}: expected one secret capture");
            for input in [token.clone(), format!("TOKEN=\"{token}\"")] {
                let captures = regex.captures(input.as_bytes()).unwrap_or_else(|| panic!("{id}"));
                assert_eq!(captures.get(1).unwrap().as_bytes(), token.as_bytes(), "{id}");
                assert!(!filter_discards(rule, "fixture.txt", token, &input, &[]), "{id}");
            }
            assert!(!regex.is_match(negative.as_bytes()), "{id}");
            selected.rules.insert(rule.id.clone(), rule.clone());
        }

        let db = crate::RulesDatabase::from_rule_collection(selected).unwrap();
        for (id, token, _) in cases {
            let bytes = token.as_bytes();
            let (regions, _) = db.gate().scan_regions(bytes, |_| true);
            let mut found = false;
            for (index, search) in regions {
                if db.get_rule(index).unwrap().id() != format!("betterleaks.{id}") {
                    continue;
                }
                let re = db.matcher(index).unwrap();
                let mut caps = re.captures();
                let mut scratch = re.scratch(false);
                let hit = match search {
                    crate::gate::Search::Starts(starts) => starts.into_iter().any(|at| {
                        re.search_range_using(bytes, at..bytes.len(), true, &mut caps, &mut scratch)
                    }),
                    crate::gate::Search::Windows(windows) => windows.into_iter().any(|range| {
                        re.search_range_using(bytes, range, false, &mut caps, &mut scratch)
                    }),
                };
                if hit {
                    let g = caps.get_group(1).unwrap();
                    assert_eq!(&bytes[g.start..g.end], bytes);
                    found = true;
                }
            }
            assert!(found, "{id}: pure-Rust gate did not detect the token");
        }
    }

    #[test]
    fn builtin_catalog_tracks_betterleaks_release() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        assert_eq!(rules.num_rules(), 617);
        assert_eq!(get_builtin_rules(None).unwrap().num_rules(), 615);
        let provenance: serde_json::Value = serde_json::from_str(BUILTIN_RULE_PROVENANCE).unwrap();
        assert_eq!(
            provenance["betterleaks"]["revision"],
            "3364b2f25368756eba154fd46ff6d68b8d1bd6a1"
        );
        assert_eq!(
            rules.rules.values().filter(|rule| rule.id.starts_with("veles.")).count(),
            16,
            "retain all selected Veles detectors and their four hidden component rules"
        );
        assert_eq!(
            rules
                .rules
                .values()
                .filter(|rule| rule.id.starts_with("veles.") && rule.visible)
                .count(),
            12,
            "retain all selected Veles detectors"
        );
        assert_eq!(
            rules.rules.values().filter(|rule| rule.id.starts_with("kingfisher.")).count(),
            83,
            "retain all first-party connection-string and provider rules"
        );
        for id in [
            "kingfisher.fireworks-ai-api-key",
            "kingfisher.glean-api-token",
            "kingfisher.convex-cli-access-token",
            "kingfisher.azure-openai.api-key",
            "kingfisher.browserbase-api-key",
        ] {
            assert!(rules.rules.contains_key(id), "missing bundled first-party rule {id}");
        }
    }

    #[test]
    fn retired_first_party_providers_do_not_ship_parallel_rules() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        for provider in ["alchemy", "composio", "e2b", "firecrawl", "infisical"] {
            let prefix = format!("kingfisher.{provider}");
            assert!(
                !rules.rules.keys().any(|id| id == &prefix
                    || (id.starts_with(&prefix)
                        && matches!(id.as_bytes().get(prefix.len()), Some(b'.' | b'-')))),
                "{provider}: a retired first-party rule is still bundled"
            );
        }
        for id in [
            "betterleaks.composio-api-key",
            "betterleaks.e2b-api-key",
            "betterleaks.firecrawl-api-key",
        ] {
            assert!(matches!(rules.rules[id].validation, Some(Validation::Betterleaks(_))));
        }
    }

    #[test]
    fn betterleaks_v2_0_3_detectors_detect_and_compile() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();

        for removed in ["betterleaks.adobe-client-id", "betterleaks.bittrex-secret-key"] {
            assert!(!rules.rules.contains_key(removed), "{removed} should be removed in v2.0.3");
        }

        let mut selected = Rules::new();
        for id in [
            "betterleaks.adafruit-api-key",
            "betterleaks.adobe-client-secret",
            "betterleaks.adobe-client-secret-identifier",
            "betterleaks.assemblyai-api-key",
            "betterleaks.beamer-api-token",
            "betterleaks.bittrex-access-key",
            "betterleaks.contentful-delivery-api-token",
            "betterleaks.contentful-delivery-api-token-identifier",
            "betterleaks.curl-auth-header",
            "betterleaks.deepgram-api-key",
            "betterleaks.defined-networking-api-token",
            "betterleaks.doppler-api-token",
            "betterleaks.dropbox-api-token",
            "betterleaks.dropbox-api-token-identifier",
            "betterleaks.dropbox-short-lived-api-token",
            "betterleaks.dropbox-short-lived-api-token.2",
        ] {
            selected.rules.insert(id.to_string(), rules.rules[id].clone());
        }

        // Hidden companion helpers added for Adobe, Contentful, and Dropbox validation.
        for (parent, helper) in [
            ("betterleaks.adobe-client-secret", "betterleaks.adobe-client-secret-identifier"),
            (
                "betterleaks.contentful-delivery-api-token",
                "betterleaks.contentful-delivery-api-token-identifier",
            ),
            ("betterleaks.dropbox-api-token", "betterleaks.dropbox-api-token-identifier"),
        ] {
            assert!(!rules.rules[helper].visible, "{helper} should be a hidden helper");
            assert!(
                rules.rules[parent]
                    .depends_on_rule
                    .iter()
                    .flatten()
                    .any(|dep| dep.rule_id == helper && dep.optional),
                "{parent} should optionally depend on {helper}"
            );
        }

        // Dropbox v2 short-lived token detector (sl.u.A + 999..1999 chars).
        let dropbox_v2 = &rules.rules["betterleaks.dropbox-short-lived-api-token.2"];
        assert!(dropbox_v2.visible);
        assert!(matches!(dropbox_v2.validation, Some(Validation::Betterleaks(_))));
        let dropbox_re = dropbox_v2.as_regex().unwrap();
        let valid_sl = format!("sl.u.A{}", "aB3_dE6-gH9jK2mN5pQ8rS1tU4vW7xY0z".repeat(31));
        assert!(valid_sl.len() >= 1005);
        assert_eq!(
            dropbox_re
                .captures(format!("DROPBOX_TOKEN=\"{valid_sl}\"").as_bytes())
                .unwrap()
                .get(1)
                .unwrap()
                .as_bytes(),
            valid_sl.as_bytes()
        );
        assert!(!dropbox_re.is_match(b"sl.u.Ashorttoken123456"));

        // AssemblyAI and Deepgram now use upstream Betterleaks v2.0.3 validation.
        let Some(Validation::Betterleaks(assemblyai_val)) =
            &rules.rules["betterleaks.assemblyai-api-key"].validation
        else {
            panic!("assemblyai-api-key should retain Betterleaks validation");
        };
        #[cfg(debug_assertions)]
        assert!(
            assemblyai_val.source.contains("/v2/transcript/00000000-0000-0000-0000-000000000000")
        );
        #[cfg(not(debug_assertions))]
        let _ = assemblyai_val;
        let Some(Validation::Betterleaks(deepgram_val)) =
            &rules.rules["betterleaks.deepgram-api-key"].validation
        else {
            panic!("deepgram-api-key should retain Betterleaks validation");
        };
        #[cfg(debug_assertions)]
        assert!(deepgram_val.source.contains("/v1/auth/token"));
        assert!(deepgram_val.analyze.is_some());

        // Doppler gains upstream validation while keeping its Kingfisher revocation binding.
        assert!(matches!(
            rules.rules["betterleaks.doppler-api-token"].validation,
            Some(Validation::Betterleaks(_))
        ));
        assert!(rules.rules["betterleaks.doppler-api-token"].revocation.is_some());

        // Bittrex access key now covers merged secret assignments and multiline YAML structure.
        let bittrex_re = rules.rules["betterleaks.bittrex-access-key"].as_regex().unwrap();
        let bittrex_secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        for input in [
            format!("bittrex_secret_key = \"{bittrex_secret}\""),
            format!("bittrex:\n  api_secret: \"{bittrex_secret}\""),
        ] {
            assert_eq!(
                bittrex_re.captures(input.as_bytes()).unwrap().get(1).unwrap().as_bytes(),
                bittrex_secret.as_bytes()
            );
        }

        // curl-auth-header matches unquoted headers and filters AWS4/SCRAM auth schemes.
        let curl = &rules.rules["betterleaks.curl-auth-header"];
        let curl_re = curl.as_regex().unwrap();
        let unquoted = "curl -H X-Api-Key:tok_9f8e7d6c5b4a3210 https://api.example";
        let caps = curl_re.captures(unquoted.as_bytes()).unwrap();
        let captured = (1..caps.len()).find_map(|i| caps.get(i)).unwrap().as_bytes();
        assert_eq!(captured, b"tok_9f8e7d6c5b4a3210");
        let aws4 = "curl -H \"Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\" https://s3.amazonaws.com";
        assert!(filter_discards(curl, "fixture.sh", "AWS4-HMAC-SHA256", aws4, &[]));

        let db = crate::RulesDatabase::from_rule_collection(selected).unwrap();
        let bittrex_index = (0..db.num_rules())
            .find(|&index| db.get_rule(index).unwrap().id() == "betterleaks.bittrex-access-key")
            .unwrap();
        for (label, input) in [
            ("assignment", format!("bittrex_secret_key = \"{bittrex_secret}\"")),
            ("yaml", format!("bittrex:\n  api_secret: \"{bittrex_secret}\"")),
        ] {
            let (regions, _) = db.gate().scan_regions(input.as_bytes(), |_| true);
            let matched = regions.iter().any(|(id, _)| *id == bittrex_index);
            assert!(matched, "pure-Rust gate must trigger on {label} fixture");
        }
    }

    #[test]
    fn betterleaks_maptiler_rules_capture_only_the_key() {
        let rules = get_builtin_rules(None).unwrap();
        let key = "X9qB2mK7pR4zT8Ab3DeF";
        for (id, input) in [
            ("maptiler-api-key", format!("maptiler_api_key={key}")),
            (
                "maptiler-api-key-url",
                format!("https://api.maptiler.com/maps/streets/style.json?foo=1&key={key})"),
            ),
        ] {
            let rule = &rules.rules[&format!("betterleaks.{id}")];
            assert!(rule.visible);
            assert!(matches!(rule.validation, Some(Validation::Betterleaks(_))));
            let regex = rule.as_regex().unwrap();
            let captures = regex.captures(input.as_bytes()).unwrap();
            assert_eq!(captures.get(1).unwrap().as_bytes(), key.as_bytes());
            assert!(!regex.is_match(input.replace(key, &format!("{key}x")).as_bytes()));
        }
    }

    #[test]
    fn betterleaks_mapbox_tokens_detect_filter_and_compile() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();

        let signature = "Ab3DeF9gHk2mNp6Qr8St0A";
        let mut selected = Rules::new();
        let mut fixtures = Vec::new();
        for (id, prefix) in [("mapbox-api-token", "pk"), ("mapbox-secret-token", "sk")] {
            let rule = &rules.rules[&format!("betterleaks.{id}")];
            assert!(rule.visible);
            assert_eq!(rule.confidence, Confidence::High);
            let Some(Validation::Betterleaks(validation)) = &rule.validation else {
                panic!("{id} should retain upstream validation")
            };
            assert!(validation.analyze.is_some(), "{id}");
            let regex = rule.as_regex().unwrap();
            // Three adjacent payload lengths exercise every base64 padding case.
            for username in ["fixture", "fixturex", "fixturexy", "fixture地图"] {
                let payload = format!(r#"{{"u":"{username}","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1"}}"#);
                let token = format!("{prefix}.{}.{signature}", URL_SAFE_NO_PAD.encode(&payload));
                for input in [token.clone(), format!("MAPBOX_TOKEN=\"{token}\"")] {
                    let captures =
                        regex.captures(input.as_bytes()).unwrap_or_else(|| panic!("{id}"));
                    assert_eq!(captures.get(1).unwrap().as_bytes(), token.as_bytes());
                    assert!(!filter_discards(rule, "fixture.txt", &token, &input, &[]), "{id}");
                }
                assert!(!regex.is_match(format!("x{token}").as_bytes()), "{id}");
                assert!(!regex.is_match(format!("{token}_").as_bytes()), "{id}");
                fixtures.push((rule.id.clone(), token));
            }
            for payload in [
                r#"{"u":"fixture","b":"clAb3DeF9gHk2mNp6Qr8St0Vw1"}"#,
                r#"{"u":"fixture","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1","extra":true}"#,
                r#"{"u":"","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1"}"#,
                r#"{"u":"fixture","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1!"}"#,
                r#"{"u":"fixture\\name","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1"}"#,
            ] {
                let token = format!("{prefix}.{}.{signature}", URL_SAFE_NO_PAD.encode(payload));
                assert!(regex.is_match(token.as_bytes()), "{id}: expected a candidate");
                assert!(
                    filter_discards(rule, "fixture.txt", &token, &token, &[]),
                    "{id}: {payload}"
                );
            }
            // The upstream structural and entropy filters must not be bypassed.
            let low_entropy_payload =
                format!(r#"{{"u":"{}","a":"{}"}}"#, "a".repeat(120), "a".repeat(20));
            let token = format!(
                "{prefix}.{}.{}",
                URL_SAFE_NO_PAD.encode(low_entropy_payload),
                "A".repeat(22)
            );
            assert!(regex.is_match(token.as_bytes()), "{id}");
            assert!(filter_discards(rule, "fixture.txt", &token, &token, &[]), "{id}");
            selected.rules.insert(rule.id.clone(), rule.clone());
        }

        let db = crate::RulesDatabase::from_rule_collection(selected).unwrap();
        for (id, token) in fixtures {
            let (regions, _) = db.gate().scan_regions(token.as_bytes(), |_| true);
            let found = regions.iter().any(|&(index, _)| db.get_rule(index).unwrap().id() == id);
            assert!(found, "{id}: pure-Rust gate did not detect the token");
        }
    }

    #[test]
    fn veles_precedence_filters_only_suppress_covered_formats() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let uri = &rules.rules["betterleaks.generic-credential-uri"];
        let password = "Ab3DeF9gHk2mNp6Qr8St0Vw1";
        for (veles_id, destination) in [
            ("bitbucketcredentials", "bitbucket.org/team/repo.git"),
            ("codecatalystcredentials", "git.us-east-1.codecatalyst.aws/v1/space/project/repo"),
            ("codecommitcredentials", "git-codecommit.us-east-1.amazonaws.com/v1/repos/repo"),
        ] {
            let url = format!("https://fixture:{password}@{destination}");
            let veles = &rules.rules[&format!("veles.secrets/{veles_id}")];
            let regex = veles.as_regex().unwrap();
            let captures = regex.captures(url.as_bytes()).unwrap();
            assert_eq!(captures.get(1).unwrap().as_bytes(), url.as_bytes());
            for path in [
                "project/.git/config",
                r"C:\project\.git\config",
                ".git-credentials",
                "shell_history",
            ] {
                assert!(
                    filter_discards(uri, path, password, &url, &[("uri", &url)]),
                    "{veles_id}: {path}"
                );
            }
            assert!(
                !filter_discards(uri, "README.md", password, &url, &[("uri", &url)]),
                "{veles_id}"
            );
        }
        for (case, (scheme, username, destination)) in [
            ("http", "fixture", "bitbucket.org/team/repo.git"),
            ("HTTPS", "fixture", "bitbucket.org/team/repo.git"),
            ("https", "", "bitbucket.org/team/repo.git"),
            ("https", "fixture", "notbitbucket.org/team/repo.git"),
            ("https", "fixture", "bitbucket.org.evil.invalid/team/repo.git"),
            ("https", "fixture", "bitbucket.org:443/team/repo.git"),
            ("https", "fixture", "bitbucket.org/team/repo.GIT"),
            ("https", "fixture", "bitbucket.org/team/repo"),
            ("https", "fixture", "codecatalyst.aws/v1/repo"),
            ("https", "fixture", "git.codecatalyst.aws.evil.invalid/v1/repo"),
            ("https", "fixture", "git-codecommit.us_east_1.amazonaws.com/v1/repos/repo"),
            ("https", "fixture", "git-codecommit.us-east-1.amazonaws.com/"),
        ]
        .into_iter()
        .enumerate()
        {
            let url = format!("{scheme}://{username}:{password}@{destination}");
            assert!(
                uri.as_regex().unwrap().is_match(url.as_bytes()),
                "expected URI candidate for negative fixture {case}"
            );
            assert!(
                !filter_discards(uri, "project/.git/config", password, &url, &[("uri", &url)]),
                "negative fixture {case} must not be suppressed"
            );
        }

        let heroku = &rules.rules["betterleaks.heroku-api-key-v2"];
        let body: String = "Ab3DeF9gHk2mNp6Qr8St0Vw1".chars().cycle().take(57).collect();
        for last in ["A", "_", "-"] {
            let token = format!("HRKU-AA{body}{last}");
            for suffix in ["", "\n", " ", "\"", ";"] {
                let input = format!("{token}{suffix}");
                let captures = heroku.as_regex().unwrap().captures(input.as_bytes()).unwrap();
                assert_eq!(captures.get(1).unwrap().as_bytes(), token.as_bytes());
                assert!(
                    !filter_discards(heroku, "fixture.txt", &token, &input, &[]),
                    "Heroku suffix {last:?}/{suffix:?} must not be suppressed after Veles retirement"
                );
            }
        }
        for id in ["betterleaks.heroku-api-key-v2", "betterleaks.slack-app-token"] {
            assert!(rules.rules[id].revocation.is_some(), "{id}");
            let Some(Validation::Betterleaks(validation)) = &rules.rules[id].validation else {
                panic!("{id} should use Betterleaks validation");
            };
            assert!(validation.analyze.is_some(), "{id} should include a Betterleaks analyzer");
        }
    }

    #[test]
    fn false_positive_filter_overrides_discard_placeholders_and_preserve_real_credentials() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();

        let curl_user = &rules.rules["betterleaks.curl-auth-user"];
        for placeholder in [
            r#""username:apiKey""#,
            r#""user:<your_access_token>""#,
            "client_id:client_secret",
            r#""{PUBLIC-KEY}:{PRIVATE-KEY}""#,
            r#""{self._args.publickey}:{self._args.privatekey}""#,
            r#""\${PUBLIC_KEY}:$\{PRIVATE_KEY}""#,
            r#"' + globalSettings.GROUP_ID + ':' + globalSettings.AGENT_API_KEY + '"#,
        ] {
            let line = format!("curl -u {placeholder} https://api.invalid");
            assert!(
                filter_discards(curl_user, "fixture.sh", placeholder, &line, &[]),
                "curl-auth-user should discard {placeholder}"
            );
        }
        for real in [r#""qooxxeln:3cd75575-6735-411c-bcf2-9c8179772f06""#, "solr:SolrRocks"] {
            let line = format!("curl -u {real} https://api.invalid");
            assert!(
                !filter_discards(curl_user, "fixture.sh", real, &line, &[]),
                "curl-auth-user should keep {real}"
            );
        }

        let curl_header = &rules.rules["betterleaks.curl-auth-header"];
        for placeholder in [
            "YOUR_JWT",
            "ACCESS_TOKEN",
            "OAUTH-TOKEN",
            "FEDERATED_TOKEN",
            "secret123",
            "mdb_authn_sk_loadTestMockValue",
        ] {
            let line =
                format!(r#"curl -H "Authorization: Bearer {placeholder}" https://api.invalid"#);
            assert!(
                filter_discards(curl_header, "fixture.sh", placeholder, &line, &[]),
                "curl-auth-header should discard {placeholder}"
            );
        }
        for real in [
            "tok_9f8e7d6c5b4a3210",
            "NHb_VhZhPOnBTSNfBSzmCmt28lLDWb2xtwr_c3DL148",
            "5b7b64bb5ce74a8d8f58d0225f98e9684ec35e6cad3140b19ce3bec15971fbab",
        ] {
            let line = format!(r#"curl -H "Authorization: Bearer {real}" https://api.invalid"#);
            assert!(
                !filter_discards(curl_header, "fixture.sh", real, &line, &[]),
                "curl-auth-header should keep {real}"
            );
        }

        let uri = &rules.rules["betterleaks.generic-credential-uri"];
        for (index, password) in [
            "password",
            "SECRET_TOKEN",
            "YOUR-PERSONAL-ACCESS-TOKEN",
            "MONGO_EXPERIMENTATION_PHOLIOTA_DB_PASSWORD",
            "destPassword",
            "srcPass",
            "authorizedPwd",
            "cluster0Password",
            "&lt;PASSWORD&gt;",
            r"\<db_password\>",
            "<64-char-hex>-<hex-ciphertext>",
            ".*",
            "token)}",
            "passwo,rd",
            "password123%40%23",
            "password%21%21%21",
            "pass%40word",
            "mongopw",
            "dstPass",
            "sup3rs3cret",
            "credentialsShouldNotBeDisplayed",
            "__ALSO_NOT_SET__",
            "ghs_abc123xyz",
        ]
        .into_iter()
        .enumerate()
        {
            let url = format!("https://svc:{password}@service.internal/api");
            assert!(
                filter_discards(uri, "fixture.env", password, &url, &[("uri", &url)]),
                "generic-credential-uri should discard fixture #{index}"
            );
        }
        for (secret, url) in [
            ("p1", "http://u1:p1@localhost:8080/test"),
            ("admin", "http://admin:admin@myservice/api"),
            ("b%40r", "https://foo:b%40r@internal.host/"),
            ("rab", "https://oof:rab@internal.host/"),
            ("80%2F@evil.com", "http://127.0.0.1:80%2F@evil.com/"),
            ("world", "mongodb://hello:world@localhost:60017"),
            ("world", "mongodb://hello:world@localhost:27017,127.0.0.1:27018/test"),
            ("p%3Aa%2Fs", "mongodb://alice%40corp:p%3Aa%2Fs@db-al2023-1.example.com/db"),
            (
                "p%3Aa%2Fs",
                "mongodb://alice%40corp:p%3Aa%2Fs@a.example.com:27017,b.example.org:27018/db",
            ),
        ] {
            assert!(
                filter_discards(uri, "fixture.go", secret, url, &[("uri", url)]),
                "generic-credential-uri should discard synthetic URI {url}"
            );
        }
        for (secret, url) in [
            (
                "S3cur3Pass99!",
                "mongodb://prod:S3cur3Pass99!@seed.example.com:27017,prod-rs0.acme.com:27017/admin",
            ),
            ("world", "mongodb://hello:world@localhost:27017,prod-rs0.acme.com:27017/admin"),
        ] {
            assert!(
                !filter_discards(uri, "fixture.go", secret, url, &[("uri", url)]),
                "generic-credential-uri must keep mixed multi-host URI {url}"
            );
        }
        for (index, password) in [
            "hunter2",
            "hunter2x",
            "fixture%3A%40password",
            "Ab3DeF9gHk2mNp6Qr8St0Vw1",
            "Ab3$x9K2)",
        ]
        .into_iter()
        .enumerate()
        {
            let url = format!("https://svc:{password}@service.internal/api");
            assert!(
                !filter_discards(uri, "fixture.env", password, &url, &[("uri", &url)]),
                "generic-credential-uri should keep fixture #{index}"
            );
        }

        let mongo = &rules.rules["betterleaks.mongodb-connection-string"];
        for placeholder in [
            "mongodb+srv://user:{password}@cluster0.invalid/db",
            "mongodb+srv://&lt;USERNAME&gt;:&lt;PASSWORD&gt;@cluster0.invalid/db",
            "mongodb+srv://*****:*****@cluster0.invalid/?tls=true",
            "mongodb+srv://readonly-user:...@cluster0.invalid/",
            "mongodb+srv://SVC_USER:MONGO_METERING_SERVICE_PASSWORD@cluster0.invalid/db",
            "mongodb+srv://docker:fakepassword@cluster0.invalid/db",
            "mongodb+srv://gha:wrong_password@cluster0.invalid/db",
            "mongodb+srv://test:newPassword123@cluster0.invalid/db",
            "mongodb://user:dst_pwd@mongo.internal:27017/db",
            "mongodb://user:sup3r_s3cr3t@mongo.internal:27017/db",
            "mongodb://user:s3cret%21@mongo.internal:27017/db",
            "mongodb://user:__ALSO_NOT_SET__@mongo.internal:27017/db",
            "mongodb+srv://alice:q9V7nB2K4xL8@cluster0.example.com/app",
            "mongodb://alice:q9V7nB2K4xL8@a.example.com:27017,b.example.org:27018/app",
            "mongodb://hello:world@localhost:27017/test",
            "mongodb://hello:world@localhost:27017,127.0.0.1:27018/test",
            r#"mongodb://host:27017"},{"user@cluster0.invalid/db"#,
        ] {
            assert!(
                filter_discards(mongo, "fixture.yml", placeholder, placeholder, &[]),
                "mongodb-connection-string should discard {placeholder}"
            );
        }
        for real in [
            "mongodb://svc_reader:q9V7nB2K4xL8@mongo.internal:27017/app",
            "mongodb+srv://charts:922FPBCCGsEdtoPP@cluster0.invalid/test",
            "mongodb://%24am:f%3Azzb%40z%2Fz%3D@127.0.0.1/admin",
            "mongodb://prod:S3cur3Pass99!@seed.example.com:27017,prod-rs0.acme.com:27017/admin",
            "mongodb://hello:world@localhost:27017,prod-rs0.acme.com:27017/admin",
        ] {
            assert!(
                !filter_discards(mongo, "fixture.yml", real, real, &[]),
                "mongodb-connection-string should keep {real}"
            );
        }

        let apollo = &rules.rules["betterleaks.apollo-api-key.1"];
        assert!(filter_discards(
            apollo,
            "clk.c",
            "aclk_atb_apollo3_cssys",
            "apollo_key = aclk_atb_apollo3_cssys",
            &[]
        ));
        assert!(!filter_discards(
            apollo,
            "config.env",
            "Ab3DeF9gHk2mNp6Qr8St0V",
            "apollo_api_key=Ab3DeF9gHk2mNp6Qr8St0V",
            &[]
        ));

        let slack = &rules.rules["betterleaks.slack-webhook-url"];
        for fake in [
            "https://hooks.slack.com/services/T11111111/B11111111/YYYYYYYYYYYYYYYYYYYYYYYY",
            "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
            "https://hooks.slack.com/services/TXXXXXXXX/BYYYYYYYY/ZZZZZZZZZZZZZZZZZZZZZZZZ",
        ] {
            assert!(
                filter_discards(slack, "fixture.yml", fake, fake, &[]),
                "slack-webhook-url should discard {fake}"
            );
        }
        let real_slack =
            "https://hooks.slack.com/services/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";
        assert!(!filter_discards(slack, "fixture.yml", real_slack, real_slack, &[]));

        let dd_api = &rules.rules["betterleaks.datadog-api-key"];
        assert!(filter_discards(
            dd_api,
            "fixture.env",
            "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
            "datadog_api_key=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
            &[]
        ));
        assert!(!filter_discards(
            dd_api,
            "fixture.env",
            "26420551af2fa208751bb3a8d64840f1",
            "datadog_api_key=26420551af2fa208751bb3a8d64840f1",
            &[]
        ));

        let dd_app = &rules.rules["betterleaks.datadog-application-key"];
        assert!(filter_discards(
            dd_app,
            "fixture.java",
            "datadogShardingMetricsIntegrationEnabled",
            "datadog_app_key = datadogShardingMetricsIntegrationEnabled",
            &[]
        ));
        assert!(!filter_discards(
            dd_app,
            "fixture.env",
            "26420551af2fa208751bb3a8d64840f1a9c4e7b2",
            "datadog_app_key=26420551af2fa208751bb3a8d64840f1a9c4e7b2",
            &[]
        ));

        let jwt = &rules.rules["betterleaks.jwt"];
        let jwt_io_sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let jwt_alg_none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyXzQ5MjEiLCJpYXQiOjE3MDAwMDAwMDB9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let jwt_short_sig = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ5MjEiLCJpYXQiOjE3MDAwMDAwMDB9.signature";
        let jwt_real = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ5MjEiLCJpYXQiOjE3MDAwMDAwMDB9.7xK2mN9pQ4rS6tU8vW0xY1zA3bC5dE7fG9hI2jK4lM6";
        for bad_jwt in [jwt_io_sample, jwt_alg_none, jwt_short_sig] {
            assert!(
                filter_discards(jwt, "fixture.ts", bad_jwt, bad_jwt, &[]),
                "jwt filter should discard {bad_jwt}"
            );
        }
        assert!(
            !filter_discards(jwt, "fixture.ts", jwt_real, jwt_real, &[]),
            "jwt filter should preserve valid signed JWT"
        );

        let aws = &rules.rules["betterleaks.aws-access-token"];
        for fake in ["AKIASOMEAWSACCESSKEY", "AKIAFAKEAWSACCESSKEY", "AKIA123456789EXAMPLE"] {
            assert!(
                filter_discards(
                    aws,
                    "fixture.env",
                    fake,
                    &format!("AWS_ACCESS_KEY_ID={fake}"),
                    &[]
                ),
                "aws-access-token should discard {fake}"
            );
        }
        let real_aws = "AKIA7Q2M9X4K8R3P5W6N";
        assert!(!filter_discards(
            aws,
            "fixture.env",
            real_aws,
            &format!("AWS_ACCESS_KEY_ID={real_aws}"),
            &[]
        ));

        let vercel = &rules.rules["betterleaks.vercel-api-token"];
        assert!(filter_discards(
            vercel,
            "fixture.ts",
            "Ab3DeF9gHk2mNp6Qr8St0Vw1",
            "vercelUserId = 'Ab3DeF9gHk2mNp6Qr8St0Vw1'",
            &[]
        ));
        assert!(!filter_discards(
            vercel,
            "fixture.env",
            "Ab3DeF9gHk2mNp6Qr8St0Vw1",
            "VERCEL_TOKEN=Ab3DeF9gHk2mNp6Qr8St0Vw1",
            &[]
        ));

        let ibm = &rules.rules["betterleaks.ibm-cloud-user-api-key"];
        let ibm_token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY-z_C9dEf1234";
        let ibm_fp_line = format!("MSi2OBXi,{ibm_token}");
        let ibm_fp_match = ibm
            .as_regex()
            .unwrap()
            .find(ibm_fp_line.as_bytes())
            .expect("ibm rule should match substring bx candidate");
        assert!(
            evaluate_filter(
                ibm.betterleaks_filter.as_ref().unwrap(),
                &BetterleaksFilterContext {
                    attributes: None,
                    path: "fixture.txt",
                    secret: ibm_token,
                    full_match: std::str::from_utf8(ibm_fp_match.as_bytes()).unwrap(),
                    line: &ibm_fp_line,
                    fragment_raw: &ibm_fp_line,
                    match_start_idx: ibm_fp_match.start(),
                    match_end_idx: ibm_fp_match.end(),
                    match_line_start_idx: ibm_fp_match.start(),
                    match_line_end_idx: ibm_fp_match.end(),
                    rule_id: &ibm.id,
                    description: &ibm.name,
                    captures: Default::default(),
                },
            )
            .unwrap()
            .discard
        );
        assert!(!filter_discards(
            ibm,
            "fixture.env",
            ibm_token,
            &format!("bx_api_key={ibm_token}"),
            &[]
        ));

        let gitlab_pat = &rules.rules["betterleaks.gitlab-pat"];
        for fake in ["glpat-JUST20LETTERS1234567", "glpat-t0_abc123_x-yzABCDEF12"] {
            assert!(filter_discards(
                gitlab_pat,
                "fixture.rb",
                fake,
                &format!("token = '{fake}'"),
                &[]
            ));
        }
        assert!(!filter_discards(
            gitlab_pat,
            "fixture.env",
            "glpat-9xK2mN7pQ4rS6tU8vW0y",
            "GITLAB_TOKEN=glpat-9xK2mN7pQ4rS6tU8vW0y",
            &[]
        ));

        let gcp_sa = &rules.rules["betterleaks.gcp-service-account"];
        let gcp_fake = r#"{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nPRIVATE_KEY\n-----END PRIVATE KEY-----\n","client_email":"test@proj.iam.gserviceaccount.com"}"#;
        assert!(filter_discards(gcp_sa, "fixture.json", gcp_fake, gcp_fake, &[]));
        let gcp_valid = r#"{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIDU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1\n-----END PRIVATE KEY-----\n","client_email":"svc@proj.iam.gserviceaccount.com"}"#;
        assert!(!filter_discards(gcp_sa, "fixture.json", gcp_valid, gcp_valid, &[]));

        let mut selected = Rules::new();
        for rule in [
            curl_user,
            curl_header,
            uri,
            mongo,
            apollo,
            slack,
            dd_api,
            dd_app,
            jwt,
            aws,
            vercel,
            ibm,
            gitlab_pat,
            gcp_sa,
        ] {
            selected.rules.insert(rule.id.clone(), rule.clone());
        }
        crate::RulesDatabase::from_rule_collection(selected).unwrap();
    }

    #[test]
    fn connection_string_rules_are_available_at_default_confidence() {
        let rules = get_builtin_rules(None).unwrap();
        assert!(rules.num_rules() >= 400);
        let high_confidence = get_builtin_rules(Some(Confidence::High)).unwrap();
        for suffix in ["unquoted", "double-quoted", "single-quoted", "odbc-braced"] {
            let id = format!("kingfisher.connection-string.password.{suffix}");
            let rule = &rules.rules[&id];
            assert_eq!(rule.confidence, Confidence::Medium);
            assert!(rule.visible);
            assert_eq!(rule.as_anchored_regex().unwrap().captures_len(), 2);
            assert!(rule.validation.is_none());
            assert!(rule.revocation.is_none());
            assert!(!high_confidence.rules.contains_key(&id));
        }
    }

    #[test]
    fn builtin_catalog_excludes_filename_only_detectors() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        assert!(!rules.rules.contains_key("betterleaks.pkcs12-file"));
        for rule in rules.rules.values() {
            assert!(!rule.betterleaks_path_only, "unexpected filename-only rule {}", rule.id);
        }
        let provenance: serde_json::Value = serde_json::from_str(BUILTIN_RULE_PROVENANCE).unwrap();
        assert!(provenance["rules"].get("betterleaks.pkcs12-file").is_none());
    }

    #[test]
    fn bundled_rule_files_are_sorted_and_complete() {
        let files = get_builtin_rule_files().unwrap();
        assert_eq!(files.len(), 3);
        assert!(files.windows(2).all(|pair| pair[0].0 <= pair[1].0));
    }

    #[test]
    fn readable_files_load_identically_to_embedded_catalog() {
        let manifest: serde_json::Value = serde_json::from_str(BUILTIN_RULE_PROVENANCE).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("generated");
        let paths: std::collections::BTreeSet<_> = manifest["rules"]
            .as_object()
            .unwrap()
            .values()
            .map(|record| root.join(record["generated_file"].as_str().unwrap()))
            .collect();
        assert_eq!(
            paths,
            [
                root.join("rules/betterleaks.yml"),
                root.join("rules/kingfisher.yml"),
                root.join("rules/veles.yml"),
            ]
            .into_iter()
            .collect()
        );
        let exported = Rules::from_yaml_files(paths, Confidence::Low).unwrap();
        let embedded = get_builtin_rules(Some(Confidence::Low)).unwrap();
        assert_eq!(
            serde_json::to_value(&exported.rules).unwrap(),
            serde_json::to_value(&embedded.rules).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&exported.betterleaks_prefilter).unwrap(),
            serde_json::to_value(&embedded.betterleaks_prefilter).unwrap()
        );
        // Embedded entries remain valid YAML 1.2 for callers that parse `get_builtin_rule_files()`
        // directly with a YAML parser, with hoisted global filters expanded onto each rule.
        for (name, bytes) in get_builtin_rule_files().unwrap() {
            let doc = yaml_serde::from_slice::<serde_json::Value>(&bytes).unwrap_or_else(|e| {
                panic!("embedded {} must stay valid YAML 1.2: {e}", name.display())
            });
            assert!(
                doc.get("betterleaks_global_filter").is_none(),
                "public get_builtin_rule_files() must expand hoisted filters in {}",
                name.display()
            );
            if name.ends_with("betterleaks.yml") {
                let rules = doc["rules"].as_array().unwrap();
                assert!(
                    rules.iter().any(|r| r.get("betterleaks_filter").is_some()),
                    "betterleaks.yml returned by get_builtin_rule_files() must include expanded filters"
                );
            }
        }
    }

    #[test]
    fn builtin_rule_files_are_cached() {
        assert!(std::ptr::eq(builtin_rule_files().unwrap(), builtin_rule_files().unwrap()));
    }

    #[test]
    fn default_rules_are_namespaced_by_source() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();

        assert!(rules.num_rules() >= 400);
        // Each source has its own namespace, including the rare first-party rules.
        assert!(rules.rules.keys().all(|id| {
            id.starts_with("betterleaks.")
                || id.starts_with("veles.")
                || id.starts_with("kingfisher.")
        }));
        for rule in rules.rules.values() {
            for dependency in rule.depends_on_rule.iter().flatten() {
                assert!(
                    rules.rules.contains_key(&dependency.rule_id),
                    "{} depends on missing rule {}",
                    rule.id,
                    dependency.rule_id
                );
            }
        }

        let app_config = rules
            .rules
            .get("betterleaks.azure-app-configuration-connection-string")
            .expect("generated Betterleaks rule should exist");
        let regex = app_config.as_regex().unwrap();
        let captures = regex
            .captures(
                b"Endpoint=https://demo.azconfig.io;Id=abcde;Secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            )
            .expect("generated Betterleaks rule should match");
        assert_eq!(
            captures.get(app_config.betterleaks_secret_group.unwrap()).unwrap().as_bytes(),
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        );

        assert!(rules.betterleaks_prefilter.is_some());
        assert!(
            rules.rules["betterleaks.browserstack-access-key.1"]
                .depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "BROWSERSTACK_USERNAME_1" && dep.verify_candidates)
        );
        assert!(
            rules.rules["betterleaks.clickhouse-cloud-api-secret-key"]
                .depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "CLICKHOUSE_CLOUD_KEY_ID" && dep.verify_candidates)
        );
        assert!(
            rules.rules["betterleaks.mongodb-atlas-service-account-secret"]
                .depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "MONGODB_ATLAS_SERVICE_ACCOUNT_ID"
                    && dep.verify_candidates)
        );
        assert!(
            rules.rules["betterleaks.planetscale-api-token"]
                .depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "PLANETSCALE_ID" && dep.verify_candidates)
        );
        assert!(
            rules.rules["betterleaks.razorpay-key-secret.1"]
                .depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "RAZORPAY_KEY_ID_1" && dep.verify_candidates)
        );
        assert!(
            rules.rules["betterleaks.wiz-client-secret.1"]
                .depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "WIZ_CLIENT_ID_1" && dep.verify_candidates)
        );

        let aws = rules.rules.get("betterleaks.aws-access-token").unwrap();
        assert!(
            aws.depends_on_rule
                .iter()
                .flatten()
                .any(|dep| dep.variable == "AWS_SECRET_ACCESS_KEY" && dep.verify_candidates)
        );
        assert!(matches!(aws.revocation, Some(Revocation::AWS)));
        let Some(Validation::Betterleaks(aws_validation)) = &aws.validation else {
            panic!("AWS should use Betterleaks validation");
        };
        assert_eq!(
            aws_validation.capabilities.access_map.as_ref().unwrap().handler,
            BetterleaksAccessMapHandler::Aws
        );
        let bindings = aws_validation.capabilities.revocation_bindings.as_ref().unwrap();
        assert_eq!(bindings.secret, "components.aws-secret-access-key");
        assert_eq!(bindings.variables["AKID"], "finding.secret");

        let session = rules
            .rules
            .get("betterleaks.aws-session-token")
            .expect("AWS session-token compatibility rule should exist");
        assert_eq!(session.name, "AWS Session Token");
        assert!(session.depends_on_rule.iter().flatten().all(|dep| dep.verify_candidates));
        assert!(matches!(session.validation, Some(Validation::AWS)));
        let session_regex = session.as_regex().unwrap();
        let session_captures = session_regex
            .captures(br#""AWS_SESSION_TOKEN": "Ab9xQ7mN2kLp4RsT""#)
            .expect("AWS session-token rule should match a quoted structured key");
        assert_eq!(session_captures.get(1).unwrap().as_bytes(), b"Ab9xQ7mN2kLp4RsT");
        assert_eq!(
            session
                .depends_on_rule
                .iter()
                .flatten()
                .map(|dependency| (dependency.rule_id.as_str(), dependency.variable.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("betterleaks.aws-access-token", "AKID"),
                ("betterleaks.aws-secret-access-key", "AWS_SECRET_ACCESS_KEY"),
            ]
        );

        for (id, handler) in [
            ("betterleaks.auth0-client-secret.1", BetterleaksAccessMapHandler::Auth0),
            ("betterleaks.monday-api-token.1", BetterleaksAccessMapHandler::Monday),
        ] {
            let rule = rules.rules.get(id).expect("generated Betterleaks rule should exist");
            let Some(Validation::Betterleaks(validation)) = &rule.validation else {
                panic!("{id} should use Betterleaks validation");
            };
            let mapping = validation
                .capabilities
                .access_map
                .as_ref()
                .unwrap_or_else(|| panic!("{id} should have access-map capabilities"));
            assert_eq!(mapping.handler, handler);
        }

        let auth0 = rules.rules["betterleaks.auth0-client-secret.1"]
            .validation
            .as_ref()
            .and_then(|validation| match validation {
                Validation::Betterleaks(validation) => validation.capabilities.access_map.as_ref(),
                _ => None,
            })
            .expect("Auth0 access-map capabilities should exist");
        assert_eq!(auth0.inputs["client_id"], "components.auth0-client-id.1");
        assert_eq!(auth0.inputs["domain"], "components.auth0-domain.1");

        let Some(Validation::Betterleaks(paypal)) =
            &rules.rules["betterleaks.paypal-client-secret.1"].validation
        else {
            panic!("PayPal rule should use Betterleaks validation");
        };
        assert!(
            paypal.analyze.is_some() && paypal.capabilities.access_map.is_none(),
            "PayPal access mapping should route through Betterleaks native analyze"
        );
        assert_eq!(paypal.components["paypal-client-id.1"], "PAYPAL_CLIENT_ID_1");

        let google_api_key = rules.rules.get("betterleaks.gcp-api-key").unwrap();
        let Some(Validation::Betterleaks(google_api_key_validation)) = &google_api_key.validation
        else {
            panic!("Google API key should use Betterleaks validation");
        };
        assert_eq!(
            google_api_key_validation.capabilities.access_map.as_ref().unwrap().handler,
            BetterleaksAccessMapHandler::GcpApiKey
        );

        let gcp = rules.rules.get("betterleaks.gcp-service-account").unwrap();
        assert!(matches!(gcp.revocation, Some(Revocation::GCP)));

        let generic = rules.rules.get("betterleaks.generic-api-key").expect("generic API-key rule");
        assert_eq!(generic.confidence, Confidence::Low);
        assert_eq!(generic.specificity, -100);
        let generic_filter =
            serde_json::to_string(generic.betterleaks_filter.as_ref().unwrap()).unwrap();
        assert!(!generic_filter.contains("setConfidence"));
        // "level" remains a legitimate rejection-list string, not a confidence variable.
        let level_identifier = serde_json::to_string(&crate::BetterleaksExpr::Identifier {
            value: "level".to_string(),
        })
        .unwrap();
        assert!(!generic_filter.contains(&level_identifier));
        assert!(!generic_filter.contains(r#""name":"level""#));
        for id in ["generic-password", "generic-username"] {
            assert!(!rules.rules.contains_key(&format!("betterleaks.{id}")), "unexpected {id}");
        }

        let mongodb = rules.rules.get("betterleaks.mongodb-connection-string").unwrap();
        assert!(matches!(mongodb.validation, Some(Validation::MongoDB)));
        // Self-managed / RDS-style clusters commonly present private-CA certs.
        // Only honored when the operator also passes `--tls-mode lax`.
        assert_eq!(mongodb.tls_mode, Some(TlsMode::Lax));

        let jwt = rules.rules.get("betterleaks.jwt").unwrap();
        assert!(matches!(jwt.validation, Some(Validation::JWT)));
        // Self-hosted IdPs commonly serve JWKS from a private CA.
        assert_eq!(jwt.tls_mode, Some(TlsMode::Lax));

        let private_key = rules.rules.get("betterleaks.private-key").unwrap();
        assert!(matches!(private_key.validation, Some(Validation::Assumed)));

        let polymarket = rules.rules.get("betterleaks.polymarket-private-key").unwrap();
        assert!(matches!(
            polymarket.validation,
            Some(Validation::Ethereum(EthereumValidation::PrivateKey))
        ));

        for id in [
            "generic-credential-uri",
            "gitlab-incoming-mail-address-token",
            "circleci-project-token",
            "cloudflare-api-key.1",
            "digitalocean-pat",
            "heroku-api-key-v2",
            "npm-access-token",
            "openrouter-api-key",
            "postman-api-token",
            "pypi-upload-token",
            "sendgrid-api-token",
            "slack-app-token",
            "slack-config-access-token",
            "slack-config-refresh-token",
            "xai-api-key",
        ] {
            assert!(rules.rules.contains_key(&format!("betterleaks.{id}")), "missing {id}");
        }
        assert!(rules.rules.contains_key("betterleaks.voyageai-api-key"));

        let hcp = rules.rules.get("veles.secrets/hcpclientcredentials").unwrap();
        assert!(matches!(hcp.validation, Some(Validation::Http(_))));

        for id in [
            "betterleaks.anthropic-api-key",
            "betterleaks.gcp-api-key",
            "betterleaks.github-app-token",
            "betterleaks.notion-api-token",
            "betterleaks.openai-api-key",
            "betterleaks.resend-api-key.1",
            "betterleaks.twilio-api-key",
            "betterleaks.vercel-ai-gateway-key",
            "betterleaks.doppler-api-token",
            "betterleaks.heroku-api-key",
            "betterleaks.heroku-api-key-v2",
            "betterleaks.slack-legacy-token",
            "betterleaks.slack-user-token",
            "betterleaks.twitch-api-token",
            "betterleaks.vercel-app-access-token",
            "betterleaks.vercel-app-refresh-token",
        ] {
            assert!(rules.rules[id].revocation.is_some(), "{id} should support revocation");
        }

        // No public credential-specific contract exists for these credential families.
        // Do not substitute account-wide resets or apply ordinary-key APIs to admin keys.
        for id in ["betterleaks.rubygems-api-token", "betterleaks.anthropic-admin-api-key"] {
            assert!(rules.rules[id].revocation.is_none(), "{id} needs an owner/partner flow");
        }

        for id in [
            "veles.secrets/bitbucketcredentials",
            "veles.secrets/circleciproject",
            "veles.secrets/codecatalystcredentials",
            "veles.secrets/codecommitcredentials",
            "veles.secrets/postmancollectiontoken",
            "veles.secrets/slackappconfigrefreshtoken",
        ] {
            let rule = &rules.rules[id];
            assert!(rule.visible, "{id} should be the visible detector for its format");
            assert!(matches!(rule.validation, Some(Validation::Http(_))));
        }

        for (id, replacement) in [
            ("veles.secrets/cloudflareapitoken", "betterleaks.cloudflare-api-key.1"),
            ("veles.secrets/digitaloceanapikey", "betterleaks.digitalocean-pat"),
            ("veles.secrets/grokxaiapikey", "betterleaks.xai-api-key"),
            ("veles.secrets/herokuplatformkey", "betterleaks.heroku-api-key-v2"),
            ("veles.secrets/npmjsaccesstoken", "betterleaks.npm-access-token"),
            ("veles.secrets/openrouter", "betterleaks.openrouter-api-key"),
            ("veles.secrets/postmanapikey", "betterleaks.postman-api-token"),
            ("veles.secrets/sendgrid", "betterleaks.sendgrid-api-token"),
            ("veles.secrets/slackappconfigaccesstoken", "betterleaks.slack-config-access-token"),
            ("veles.secrets/slackappleveltoken", "betterleaks.slack-app-token"),
        ] {
            assert!(
                !rules.rules.contains_key(id),
                "{id} was retired in favor of live-validated Betterleaks detection"
            );
            assert_eq!(
                crate::legacy_aliases::replacements_for(id).unwrap(),
                [replacement],
                "{id} must still resolve to its replacement"
            );
        }

        for (id, sample, line) in [
            (
                "betterleaks.cloudflare-api-key.1",
                "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY-z_C9dEf",
                "CLOUDFLARE_API_TOKEN=aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY-z_C9dEf",
            ),
            (
                "betterleaks.digitalocean-pat",
                "dop_v1_a9f3c7e1b5d28460f2a8c4e6b1d93750a3e5c7b9d1f30527496b8d0f2a4c6e81",
                "dop_v1_a9f3c7e1b5d28460f2a8c4e6b1d93750a3e5c7b9d1f30527496b8d0f2a4c6e81",
            ),
            (
                "betterleaks.heroku-api-key-v2",
                "HRKU-AAAb3DeF9gHk2mNp6Qr8St0Vw1Ab3DeF9gHk2mNp6Qr8St0Vw1Ab3DeF9gHk",
                "HRKU-AAAb3DeF9gHk2mNp6Qr8St0Vw1Ab3DeF9gHk2mNp6Qr8St0Vw1Ab3DeF9gHk",
            ),
            (
                "betterleaks.npm-access-token",
                "npm_aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY9zC2",
                "npm_aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY9zC2",
            ),
            (
                "betterleaks.openrouter-api-key",
                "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",
                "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",
            ),
            (
                "betterleaks.postman-api-token",
                "PMAK-67a9f3c7e1b5d28460f2a8c4-e6b1d93750a3e5c7b9d1f30527496b8d0f",
                "PMAK-67a9f3c7e1b5d28460f2a8c4-e6b1d93750a3e5c7b9d1f30527496b8d0f",
            ),
            (
                "betterleaks.sendgrid-api-token",
                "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",
                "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",
            ),
            (
                "betterleaks.slack-app-token",
                "xapp-1-A01C259PH2A-1440755929120-7d5241948a2cc1b464add85df8a8e75f9040ae2869f6599926ed0b9dcafdb32b",
                "xapp-1-A01C259PH2A-1440755929120-7d5241948a2cc1b464add85df8a8e75f9040ae2869f6599926ed0b9dcafdb32b",
            ),
            (
                "betterleaks.slack-config-access-token",
                "xoxe.xoxp-1-Mi0yLTEyMzQ1Njc4OTAtMTIzNDU2Nzg5MC0xMjM0NTY3ODkwLWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ubw",
                "xoxe.xoxp-1-Mi0yLTEyMzQ1Njc4OTAtMTIzNDU2Nzg5MC0xMjM0NTY3ODkwLWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ubw",
            ),
            (
                "betterleaks.xai-api-key",
                "xai-Ab3DeF9gHk2mNp6Qr8St0Vw1XyZ4aB7cD0eF3gH6iJ9kL2mN5oP8qR1sT4uV7wX0yZ3aB6cD9eF2gH5i",
                "xai-Ab3DeF9gHk2mNp6Qr8St0Vw1XyZ4aB7cD0eF3gH6iJ9kL2mN5oP8qR1sT4uV7wX0yZ3aB6cD9eF2gH5i",
            ),
        ] {
            let rule = &rules.rules[id];
            assert!(rule.visible, "{id} should be visible");
            assert!(
                matches!(rule.validation, Some(Validation::Betterleaks(_))),
                "{id} should use Betterleaks validation"
            );
            assert!(rule.as_regex().unwrap().is_match(line.as_bytes()), "{id} should match");
            if rule.betterleaks_filter.is_some() {
                assert!(
                    !filter_discards(rule, "fixture.txt", sample, line, &[]),
                    "{id} should not discard its own tokens after Veles retirement"
                );
            }
        }

        for (id, expected_handler) in [
            ("betterleaks.digitalocean-pat", BetterleaksAccessMapHandler::Digitalocean),
            ("betterleaks.digitalocean-access-token", BetterleaksAccessMapHandler::Digitalocean),
            ("betterleaks.hashicorp-tf-api-token", BetterleaksAccessMapHandler::Terraform),
        ] {
            let Some(Validation::Betterleaks(validation)) = &rules.rules[id].validation else {
                panic!("{id} should use Betterleaks validation");
            };
            assert_eq!(
                validation.capabilities.access_map.as_ref().map(|map| &map.handler),
                Some(&expected_handler),
                "{id} should expose {expected_handler:?} access map"
            );
        }

        for id in [
            "betterleaks.sendgrid-api-token",
            "betterleaks.airtable-personnal-access-token",
            "betterleaks.algolia-api-key",
            "betterleaks.harness-api-key",
            "betterleaks.huggingface-access-token",
            "betterleaks.paypal-client-secret.1",
            "betterleaks.slack-bot-token",
            "betterleaks.square-access-token",
            "betterleaks.weights-and-biases-api-key",
        ] {
            let Some(Validation::Betterleaks(validation)) = &rules.rules[id].validation else {
                panic!("{id} should use Betterleaks validation");
            };
            assert!(
                validation.analyze.is_some() && validation.capabilities.access_map.is_none(),
                "{id} should route access mapping through Betterleaks native analyze"
            );
        }

        for id in [
            "betterleaks.aiven-auth-token",
            "betterleaks.cloudflare-api-key.1",
            "betterleaks.cloudflare-api-key.2",
            "betterleaks.digitalocean-access-token",
            "betterleaks.digitalocean-pat",
            "betterleaks.discord-webhook-url",
            "betterleaks.dropbox-long-lived-api-token",
            "betterleaks.dropbox-short-lived-api-token",
            "betterleaks.dropbox-short-lived-api-token.2",
            "betterleaks.fastly-api-token",
            "betterleaks.hashicorp-tf-api-token",
            "betterleaks.heroku-api-key",
            "betterleaks.heroku-api-key-v2",
            "betterleaks.lichess-personal-access-token",
            "betterleaks.npm-access-token",
            "betterleaks.slack-app-token",
            "betterleaks.tailscale-api-key.1",
        ] {
            assert!(rules.rules[id].revocation.is_some(), "{id} should support revocation");
        }

        for id in [
            "betterleaks.aiven-auth-token",
            "betterleaks.digitalocean-access-token",
            "betterleaks.digitalocean-pat",
            "betterleaks.discord-webhook-url",
            "betterleaks.dropbox-long-lived-api-token",
            "betterleaks.flyio-access-token",
            "betterleaks.greptile-api-key",
            "betterleaks.hashicorp-tf-api-token",
            "betterleaks.heroku-api-key",
            "betterleaks.heroku-api-key-v2",
            "betterleaks.npm-access-token",
            "betterleaks.planetscale-oauth-token",
            "betterleaks.slack-app-token",
            "betterleaks.slack-config-access-token",
        ] {
            let Some(Validation::Betterleaks(validation)) = &rules.rules[id].validation else {
                panic!("{id} should use Betterleaks validation");
            };
            assert!(validation.analyze.is_some(), "{id} should include a Betterleaks analyzer");
        }

        for id in ["betterleaks.generic-credential-uri", "betterleaks.slack-config-refresh-token"] {
            assert!(
                rules.rules[id].betterleaks_filter.is_some(),
                "{id} should retain a Veles source-precedence filter"
            );
        }

        assert!(matches!(
            rules.rules["betterleaks.circleci-project-token"].validation,
            Some(Validation::Betterleaks(_))
        ));

        let uri = &rules.rules["betterleaks.generic-credential-uri"];
        assert!(matches!(uri.validation, Some(Validation::CredentialUri)));
        assert_eq!(uri.tls_mode, Some(TlsMode::Lax));
        let git_uri = "https://user:Ab3DeF9gHk2mNp6Qr8St0Vw1@bitbucket.org/team/repo.git";
        let uri_captures =
            [("uri", git_uri), ("host", "bitbucket.org"), ("password", "Ab3DeF9gHk2mNp6Qr8St0Vw1")];
        assert!(filter_discards(
            uri,
            "project/.git/config",
            "Ab3DeF9gHk2mNp6Qr8St0Vw1",
            git_uri,
            &uri_captures,
        ));
        assert!(!filter_discards(
            uri,
            "README.md",
            "Ab3DeF9gHk2mNp6Qr8St0Vw1",
            git_uri,
            &uri_captures,
        ));
    }

    /// Coverage drift guard.
    ///
    /// `assert!(num_rules() >= 400)` only catches a wholesale collapse of the
    /// catalog. This asserts that every provider Kingfisher 1.x covered and that
    /// we claim to still cover is *actually* still present, so an upstream
    /// release that drops a provider fails the build instead of silently
    /// reducing detection coverage.
    ///
    /// Resolve upstream renames or restore missing coverage when this fails.
    /// Do not remove alias entries merely to make a regressed catalog pass.
    #[test]
    fn legacy_aliases_all_resolve_against_the_builtin_catalog() {
        let rules = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let ids: Vec<&str> = rules.rules.keys().map(String::as_str).collect();

        let mut unresolved = Vec::new();
        for (alias, selectors) in crate::legacy_aliases::legacy_aliases() {
            let exact = alias.starts_with("veles.") || alias.starts_with("kingfisher.");
            if exact {
                assert_eq!(
                    selectors.len(),
                    1,
                    "retired ID {alias} must have one exact replacement"
                );
            }
            for selector in selectors {
                let matched = ids.iter().any(|id| {
                    *id == selector
                        || (!exact
                            && id.starts_with(selector.as_str())
                            && matches!(id.as_bytes().get(selector.len()), Some(b'.' | b'-')))
                });
                if !matched {
                    unresolved.push(format!("{alias} -> {selector}"));
                }
            }
        }

        assert!(
            unresolved.is_empty(),
            "legacy rule aliases no longer resolve against the built-in catalog \
             (upstream rename, or coverage regression):\n  {}",
            unresolved.join("\n  ")
        );
    }
}
