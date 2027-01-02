//! Maintainer-only rule generation. Normal crate builds never execute this tool.

#[allow(dead_code)]
#[path = "../../../crates/kingfisher-rules/build_support/betterleaks.rs"]
mod betterleaks;
#[path = "../../../crates/kingfisher-rules/build_support/builtin_docs.rs"]
mod builtin_docs;
#[path = "../../../crates/kingfisher-rules/build_support/imported_capabilities.rs"]
mod imported_capabilities;
#[path = "../../../crates/kingfisher-rules/build_support/tokenizer_data.rs"]
mod tokenizer_data;
#[allow(dead_code)]
#[path = "../../../crates/kingfisher-rules/build_support/toml_lite.rs"]
pub(crate) mod toml_lite;
#[path = "../../../crates/kingfisher-rules/build_support/veles.rs"]
mod veles;

pub(crate) fn sort_stable_by<T>(
    items: &mut [T],
    mut cmp: impl FnMut(&T, &T) -> std::cmp::Ordering,
) {
    items.sort_by(|a, b| cmp(a, b));
}

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// Betterleaks post-v2.0.3 HEAD (adds 12 new rules, expanded upstream validate/analyze/revoke).
const BETTERLEAKS_REVISION: &str = "3364b2f25368756eba154fd46ff6d68b8d1bd6a1";
const BETTERLEAKS_SHA256: &str = "8c028f464fbc2d633f0ec9668b1f438c10108c02095a2136eb354bba757cc28c";
const BETTERLEAKS_WORDS_SHA256: &str =
    "d4dd5530d98f4ff343864ed71cfc0064abeae34e4f078edc0b46590c2da8fb47";
const RULES: &str = "crates/kingfisher-rules";
const GENERATED: &str = "crates/kingfisher-rules/generated";
const DOCS: &str = "docs-site/docs/rules/builtin-rules.md";
const FIRST_PARTY_RULES: &str = "crates/kingfisher-rules/data/kingfisher-rules.yml";
const FIRST_PARTY_PROVIDER_RULES_DIR: &str = "custom-rules/llm-providers";
const FIRST_PARTY_PROVIDER_PROVENANCE: &str = "custom-rules/llm-providers/PROVENANCE.md";
const CL100K_SOURCE: &str =
    "https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken";
const CL100K_SHA256: &str = "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7";
const CL100K_LICENSE: &str = "crates/kingfisher-rules/data/cl100k-LICENSE.txt";
const BIP39_WORDS: &str = "crates/kingfisher-rules/data/bip39-english.txt.gz";
const BIP39_SOURCE: &str = "https://github.com/rust-bitcoin/rust-bip39/blob/4f182f06ce7ed707b547dbecc20128373200a89a/src/language/english.rs";
const BIP39_WORDS_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
// A null entry records an upstream NOTICE that was absent (HTTP 404) at the pinned revision.
type Sources = BTreeMap<String, Option<String>>;
type Downloader = fn(&str, bool) -> Result<Option<String>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ensure!(
        args.is_empty() || args == ["--check"] || args == ["--refresh"],
        "usage: cargo run -p kingfisher-rule-bundle -- [--check | --refresh]\n\
         No option: regenerate from archived inputs. --check: verify without writing.\n\
         --refresh: fetch pinned upstream inputs and regenerate."
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    generate(root, args.first().map(String::as_str))
}

fn generate(root: &Path, mode: Option<&str>) -> Result<()> {
    ensure!(
        BETTERLEAKS_REVISION.len() == 40
            && BETTERLEAKS_REVISION.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Betterleaks revision must be a full 40-character commit hash"
    );
    let download: Option<Downloader> = match mode {
        #[cfg(feature = "refresh")]
        Some("--refresh") => Some(download),
        #[cfg(not(feature = "refresh"))]
        Some("--refresh") => {
            anyhow::bail!(
                "--refresh requires the refresh Cargo feature; rerun without --no-default-features"
            )
        }
        _ => None,
    };
    let check = mode == Some("--check");
    let archive_path = format!("{GENERATED}/upstream-sources.json.gz");
    let mut sources: Sources = if download.is_some() {
        BTreeMap::new()
    } else {
        let bytes =
            fs::read(root.join(&archive_path)).context("run with --refresh to fetch inputs")?;
        serde_json::from_reader(GzDecoder::new(bytes.as_slice()))?
    };
    let mut used = BTreeSet::new();
    let mut source = |url: &str, optional: bool| -> Result<Option<String>> {
        used.insert(url.to_string());
        if !sources.contains_key(url) {
            let download = download
                .with_context(|| format!("missing archived input {url}; run with --refresh"))?;
            sources.insert(url.to_string(), download(url, optional)?);
        }
        let contents = sources[url].clone();
        ensure!(optional || contents.is_some(), "missing required source {url}");
        Ok(contents)
    };

    let betterleaks_base =
        format!("https://raw.githubusercontent.com/betterleaks/betterleaks/{BETTERLEAKS_REVISION}");
    let betterleaks_url = format!("{betterleaks_base}/config/betterleaks.toml");
    let contents = source(&betterleaks_url, false)?.unwrap();
    ensure!(digest(contents.as_bytes()) == BETTERLEAKS_SHA256, "Betterleaks digest mismatch");
    let words_url = format!("{betterleaks_base}/internal/words/words.txt.gz");
    let words = source(&words_url, false)?.unwrap();
    let words = decode_archived_source(&words_url, &words)?;
    ensure!(digest(&words) == BETTERLEAKS_WORDS_SHA256, "Betterleaks wordlist digest mismatch");
    let capabilities =
        fs::read_to_string(root.join(format!("{RULES}/data/imported-rules-capabilities.yml")))?;
    let (betterleaks_capabilities, veles_capabilities) =
        imported_capabilities::split_config(&capabilities)?;
    let betterleaks_permalink = format!(
        "https://github.com/betterleaks/betterleaks/blob/{BETTERLEAKS_REVISION}/config/betterleaks.toml"
    );
    let betterleaks_references = betterleaks_rule_references(&contents, &betterleaks_permalink)?;
    let yaml = betterleaks::import_config_with_references(
        &contents,
        &betterleaks_url,
        &betterleaks_capabilities,
        &betterleaks_references,
    )?;
    let veles_config = fs::read_to_string(root.join(format!("{RULES}/data/veles-rules.yml")))?;
    let veles_yaml = veles::import_config(&veles_config, &veles_capabilities, |url| {
        Ok(source(url, false)?.unwrap())
    })?;
    let first_party_source = fs::read_to_string(root.join(FIRST_PARTY_RULES))?;
    let provider_rule_files = read_provider_rule_dir(root, FIRST_PARTY_PROVIDER_RULES_DIR)?;
    let (kingfisher_yaml, first_party_provenance) =
        first_party_rules(&first_party_source, &provider_rule_files, &[&yaml, &veles_yaml])?;
    let config: yaml_serde::Value = yaml_serde::from_str(&veles_config)?;
    let revision = config["revision"].as_str().context("missing Veles revision")?;
    let veles_base = format!("https://raw.githubusercontent.com/google/osv-scalibr/{revision}");
    let mut notices = String::from(
        "Kingfisher built-in rule attribution\n\n\
         Rules are converted and modified by Kingfisher's importers and operational overlays.\n\
         The provenance manifest records source revisions, hashes, and generated rule IDs.\n\
         Exact source files, including their original headers, accompany this bundle in\n\
         upstream-sources.json.gz. Binary sources use a base64: prefix.\n\
         Compression does not change the applicable licenses.\n",
    );
    for (name, base) in [
        ("Betterleaks (MIT)", &betterleaks_base),
        ("Veles / OSV-SCALIBR (Apache-2.0)", &veles_base),
    ] {
        notices.push_str(&format!("\n===== {name} =====\n"));
        for filename in ["LICENSE", "NOTICE"] {
            let url = format!("{base}/{filename}");
            if let Some(text) = source(&url, filename == "NOTICE")? {
                notices.push_str(&format!("\n{url}\n\n{text}\n"));
            }
        }
    }
    let wordfreq_notice_url = "https://raw.githubusercontent.com/rspeer/wordfreq/912caf64b657478d1dff1138efdc078947d54bb1/NOTICE.md";
    let wordfreq_license_url = "https://creativecommons.org/licenses/by-sa/4.0/legalcode.txt";
    let wordfreq_notice = source(wordfreq_notice_url, false)?.unwrap();
    let wordfreq_license = source(wordfreq_license_url, false)?.unwrap();
    ensure!(
        digest(wordfreq_notice.as_bytes())
            == "d9b104dafe63886af55e7cea7484824e32e12d4e1f57f319923dd643b36d6b15",
        "wordfreq attribution digest mismatch"
    );
    ensure!(
        digest(wordfreq_license.as_bytes())
            == "28a9529c7d0bb4dc51f4bf5c116a3d16ef247a052f7591466768ddf563fd1cf5",
        "wordfreq data license digest mismatch"
    );
    notices.push_str(&format!("\n===== Betterleaks wordfreq-derived wordlist data (CC-BY-SA-4.0) =====\n\n{wordfreq_notice_url}\n\n{wordfreq_notice}\n{wordfreq_license_url}\n\n{wordfreq_license}\n"));
    let cl100k_license = fs::read_to_string(root.join(CL100K_LICENSE))?;
    notices.push_str(&format!(
        "\n===== cl100k tokenizer vocabulary (MIT) =====\n\n\
         Source: {CL100K_SOURCE}\n\
         Kingfisher stores the original byte-pair ranks in a compact format.\n\n\
         {cl100k_license}"
    ));
    // The indices in this list are significant. Check the canonical LF-separated
    // words, independently of the compressed file's provenance hash.
    let mut words_text = Vec::new();
    std::io::Read::read_to_end(
        &mut GzDecoder::new(fs::File::open(root.join(BIP39_WORDS))?),
        &mut words_text,
    )?;
    ensure!(digest(&words_text) == BIP39_WORDS_SHA256, "BIP-39 English wordlist digest mismatch");
    notices.push_str(&format!(
        "\n===== BIP-39 English wordlist (CC0-1.0) =====\n\n\
         Source: {BIP39_SOURCE}\n\
         Kingfisher stores the 2,048 words in their original order, one per line.\n\
         https://creativecommons.org/publicdomain/zero/1.0/\n"
    ));
    let license = fs::read_to_string(root.join("LICENSE"))?;
    notices.push_str(&format!(
        "\n===== Kingfisher first-party rules and detector exceptions (Apache-2.0) =====\n\n\
         Sources: {FIRST_PARTY_RULES}, {FIRST_PARTY_PROVIDER_RULES_DIR}/*.yml\n\
         Per-rule origins, exception reasons, and upstream migration conditions are recorded in\n\
         provenance.json and {FIRST_PARTY_PROVIDER_PROVENANCE}.\n\n\
         {license}\n"
    ));
    // Preserve distinct Go copyright/license headers in readable binary notices as well.
    let headers: BTreeSet<_> = sources
        .iter()
        .filter_map(|(url, contents)| {
            if !url.ends_with(".go") {
                return None;
            }
            contents.as_ref()?.split_once("\npackage ").map(|(header, _)| header.to_string())
        })
        .collect();
    for header in headers {
        notices.push_str(&format!("\n===== Upstream source header =====\n{header}\n"));
    }
    ensure!(
        sources.keys().all(|url| used.contains(url)),
        "archive contains unused inputs; run --refresh"
    );

    let analyze_sources =
        extract_betterleaks_analyze_sources(&contents, &betterleaks_capabilities)?;
    let bundle = rule_bundle(
        &[
            ("betterleaks.yml", &yaml),
            ("kingfisher.yml", &kingfisher_yaml),
            ("veles.yml", &veles_yaml),
        ],
        &analyze_sources,
    )?;
    let docs = builtin_docs::generate_builtin_rules_page(&[&yaml, &veles_yaml, &kingfisher_yaml])?;
    let mut artifacts = BTreeMap::from([
        (format!("{RULES}/data/betterleaks.toml.gz"), gzip(contents.as_bytes())?),
        (format!("{RULES}/data/betterleaks-words.txt.gz"), words),
        (format!("{RULES}/data/wordfreq-NOTICE.md"), wordfreq_notice.into_bytes()),
        (format!("{RULES}/data/wordfreq-LICENSE.txt"), wordfreq_license.into_bytes()),
        (format!("{GENERATED}/builtin-rules.gz"), bundle),
        (format!("{RULES}/data/cl100k-base.bin.gz"), compact_vocabulary()?),
        (archive_path, gzip(&serde_json::to_vec_pretty(&sources)?)?),
        (format!("{GENERATED}/NOTICES.txt"), notices.into_bytes()),
        (DOCS.to_string(), docs.into_bytes()),
    ]);
    let mut provenance =
        rule_provenance(&yaml, &veles_yaml, &betterleaks_url, &betterleaks_references, &config)?;
    for (id, record) in first_party_provenance {
        ensure!(provenance.insert(id.clone(), record).is_none(), "duplicate generated ID {id}");
    }
    for (provider, contents) in
        [("betterleaks", &yaml), ("veles", &veles_yaml), ("kingfisher", &kingfisher_yaml)]
    {
        let path = format!("rules/{provider}.yml");
        let header = if provider == "kingfisher" {
            "# SPDX-License-Identifier: Apache-2.0\n\
             # Generated from Kingfisher first-party provider rules and reviewed detector exceptions.\n\
             # See ../provenance.json for source hashes, origins, exception reasons, and upstream\n\
             # migration conditions, and ../NOTICES.txt for attribution and license terms.\n"
        } else {
            "# Converted and modified by Kingfisher importers and operational overlays.\n\
                      # See ../provenance.json for per-rule origins, pinned revisions, and hashes,\n\
                      # ../NOTICES.txt for attribution/licenses, and ../upstream-sources.json.gz\n\
                      # for exact upstream sources. Kingfisher-authored helpers are identified in provenance.\n"
        };
        artifacts.insert(format!("{GENERATED}/{path}"), format!("{header}{contents}").into_bytes());
        for (id, record) in &mut provenance {
            if id.starts_with(&format!("{provider}.")) {
                record["generated_file"] = Value::String(path.clone());
            }
        }
    }
    for name in ["core", "rules", "scanner"] {
        artifacts
            .insert(format!("crates/kingfisher-{name}/LICENSE"), fs::read(root.join("LICENSE"))?);
    }

    let mut inputs = [
        "LICENSE",
        "Cargo.toml",
        "Cargo.lock",
        "tools/rule-bundle/Cargo.toml",
        "tools/rule-bundle/src/main.rs",
        "crates/kingfisher-rules/Cargo.toml",
        "crates/kingfisher-rules/build.rs",
        "crates/kingfisher-rules/data/legacy-rule-aliases.yml",
        BIP39_WORDS,
        "crates/kingfisher-rules/build_support/betterleaks.rs",
        "crates/kingfisher-rules/build_support/builtin_docs.rs",
        "crates/kingfisher-rules/build_support/imported_capabilities.rs",
        "crates/kingfisher-rules/build_support/tokenizer_data.rs",
        "crates/kingfisher-rules/build_support/toml_lite.rs",
        "crates/kingfisher-rules/build_support/veles.rs",
        "crates/kingfisher-rules/data/imported-rules-capabilities.yml",
        "crates/kingfisher-rules/data/veles-rules.yml",
        FIRST_PARTY_RULES,
        "crates/kingfisher-rules/data/kingfisher-rules.md",
        FIRST_PARTY_PROVIDER_PROVENANCE,
        "crates/kingfisher-rules/data/betterleaks-words.md",
        CL100K_LICENSE,
    ]
    .into_iter()
    .map(|path| Ok((path.to_string(), digest(&fs::read(root.join(path))?))))
    .collect::<Result<BTreeMap<_, _>>>()?;
    for (rel_path, contents) in &provider_rule_files {
        inputs.insert(rel_path.clone(), digest(contents.as_bytes()));
    }
    let source_hashes: BTreeMap<_, _> = sources
        .iter()
        .map(|(url, contents)| {
            Ok((
                url,
                contents
                    .as_ref()
                    .map(|text| decode_archived_source(url, text).map(|bytes| digest(&bytes)))
                    .transpose()?,
            ))
        })
        .collect::<Result<_>>()?;
    let output_hashes: BTreeMap<_, _> =
        artifacts.iter().map(|(path, bytes)| (path, digest(bytes))).collect();
    let mut manifest = json!({
        "schema_version": 1,
        "bundle_format": "gzip / KFRULES v1 / compact JSON with shared filters",
        "transformation": "Kingfisher imports upstream rules, applies operational overlays, and includes first-party provider rules and reviewed exceptions; imported rules are modified derivatives, not verbatim upstream files.",
        "betterleaks": {"repository": "https://github.com/betterleaks/betterleaks", "revision": BETTERLEAKS_REVISION, "license": "MIT"},
        "veles": {"repository": "https://github.com/google/osv-scalibr", "revision": revision, "license": "Apache-2.0"},
        "kingfisher": {
            "source": FIRST_PARTY_RULES,
            "provider_rules_dir": FIRST_PARTY_PROVIDER_RULES_DIR,
            "provider_provenance": FIRST_PARTY_PROVIDER_PROVENANCE,
            "license": "Apache-2.0",
            "policy": "First-party provider rules and reviewed detector exceptions are bundled under the kingfisher.* namespace with source provenance.",
        },
        "bip39_english": {
            "source": BIP39_SOURCE,
            "wordlist_sha256": BIP39_WORDS_SHA256,
            "license": "CC0-1.0",
        },
        "tokenizer": {
            "format": "gzip / KFBPE v2 / single-byte tokens and tiered merge ranks",
            "source": CL100K_SOURCE,
            "source_sha256": CL100K_SHA256,
            "license": "MIT",
            "tiktoken_rs_version": "0.12.1",
            "tiktoken_rs_revision": "72a5a800651a1cea1ad609292446ba02c80e3bcd",
        },
        "source_sha256": source_hashes,
        "generator_input_sha256": inputs,
        "artifact_sha256": output_hashes,
        "rules": provenance,
    });
    // Workspace dependencies may enable serde_json's preserve_order feature.
    // Keep canonical key ordering in both standalone and workspace builds.
    manifest.sort_all_objects();
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    artifacts.insert(format!("{GENERATED}/provenance.json"), manifest_bytes);
    // Compare everything before writing anything; --check never mutates the checkout.
    let stale: Vec<_> = artifacts
        .iter()
        .filter(|(path, expected)| {
            fs::read(root.join(path)).map_or(true, |actual| actual != **expected)
        })
        .map(|(path, _)| path.as_str())
        .collect();
    let mut obsolete = Vec::new();
    find_obsolete_rule_files(
        root,
        &root.join(format!("{GENERATED}/rules")),
        &artifacts,
        &mut obsolete,
    )?;
    if check {
        ensure!(obsolete.is_empty(), "obsolete generated rule files: {obsolete:?}");
        ensure!(
            stale.is_empty(),
            "stale generated artifacts:\n{}\nrun cargo run -p kingfisher-rule-bundle",
            stale.join("\n")
        );
        println!("Rule bundle, archived inputs, provenance, notices, and docs verified offline.");
    } else {
        for path in obsolete {
            fs::remove_file(&path)?;
            println!("Removed {}", path.display());
        }
        for path in &stale {
            let output = root.join(path);
            fs::create_dir_all(output.parent().unwrap())?;
            fs::write(&output, &artifacts[*path])?;
            println!("Updated {path}");
        }
    }
    Ok(())
}

fn read_provider_rule_dir(root: &Path, relative_dir: &str) -> Result<Vec<(String, String)>> {
    let directory = root.join(relative_dir);
    let mut entries = Vec::new();
    for entry in fs::read_dir(&directory)
        .with_context(|| format!("failed to read first-party rule directory {relative_dir}"))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"));
        if !is_yaml {
            continue;
        }
        let relative = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
        let contents = fs::read_to_string(&path)
            .with_context(|| format!("failed to read first-party rule file {relative}"))?;
        entries.push((relative, contents));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    ensure!(
        !entries.is_empty(),
        "first-party rule directory {relative_dir} contains no YAML files"
    );
    Ok(entries)
}

// This directory is generator-owned. Reject stale files in check mode and remove them
// on regeneration so old layouts cannot leave duplicate rules behind.
fn find_obsolete_rule_files(
    root: &Path,
    directory: &Path,
    artifacts: &BTreeMap<String, Vec<u8>>,
    obsolete: &mut Vec<std::path::PathBuf>,
) -> Result<()> {
    if !directory.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            find_obsolete_rule_files(root, &path, artifacts, obsolete)?;
        } else {
            let relative = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            if !artifacts.contains_key(&relative) {
                obsolete.push(path);
            }
        }
    }
    obsolete.sort();
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstPartySource {
    rules: Vec<yaml_serde::Value>,
    exceptions: Vec<FirstPartyException>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstPartyException {
    rule_ids: Vec<String>,
    reason: String,
    upstream: String,
    tracking: String,
    removal_condition: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderRuleFile {
    rules: Vec<yaml_serde::Value>,
}

fn validate_first_party_rule(
    rule: &yaml_serde::Value,
    imported_ids: &BTreeSet<String>,
) -> Result<String> {
    let id = rule["id"].as_str().context("missing first-party rule ID")?;
    ensure!(
        id.starts_with("kingfisher.")
            && id.split('.').all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            }),
        "first-party rule ID must use the kingfisher namespace: {id}"
    );
    ensure!(!imported_ids.contains(id), "first-party rule overlaps imported rule {id}");
    ensure!(
        rule["pattern"].as_str().is_some_and(|pattern| !pattern.trim().is_empty()),
        "first-party rule {id} must detect content"
    );
    ensure!(
        rule["examples"].as_sequence().is_some_and(|examples| !examples.is_empty())
            && rule["negative_examples"].as_sequence().is_some_and(|examples| !examples.is_empty()),
        "first-party rule {id} requires positive and negative examples"
    );
    ensure!(
        rule["references"].as_sequence().is_some_and(|references| !references.is_empty()),
        "first-party rule {id} requires source references"
    );
    Ok(id.to_string())
}

// Combine reviewed first-party exceptions and first-party provider rules into the single
// embedded kingfisher.yml catalog, recording per-rule source provenance for every entry.
fn first_party_rules(
    source: &str,
    provider_files: &[(String, String)],
    imported: &[&str],
) -> Result<(String, BTreeMap<String, Value>)> {
    let source: FirstPartySource =
        yaml_serde::from_str(source).context("invalid first-party detector source")?;
    let mut imported_ids = BTreeSet::new();
    for yaml in imported {
        let parsed: yaml_serde::Value = yaml_serde::from_str(yaml)?;
        for rule in parsed["rules"].as_sequence().context("missing imported rules")? {
            let id = rule["id"].as_str().context("missing imported rule ID")?;
            ensure!(imported_ids.insert(id.to_string()), "duplicate imported rule ID {id}");
        }
    }
    let mut rules = BTreeMap::new();
    let mut exception_rule_ids = BTreeSet::new();
    for rule in source.rules {
        let id = validate_first_party_rule(&rule, &imported_ids)?;
        ensure!(rules.insert(id.clone(), rule).is_none(), "duplicate first-party rule ID {id}");
        exception_rule_ids.insert(id);
    }
    let mut provenance = BTreeMap::new();
    for exception in source.exceptions {
        ensure!(!exception.rule_ids.is_empty(), "first-party exception requires rule IDs");
        for (name, value) in [
            ("reason", &exception.reason),
            ("tracking", &exception.tracking),
            ("removal_condition", &exception.removal_condition),
        ] {
            ensure!(!value.trim().is_empty(), "first-party exception requires a nonempty {name}");
        }
        ensure!(
            exception.upstream == "https://github.com/betterleaks/betterleaks",
            "first-party exception upstream must be Betterleaks"
        );
        ensure!(
            ["betterleaks/betterleaks", "mongodb/kingfisher"].iter().any(|repository| {
                ["issues", "pull"].iter().any(|kind| {
                    exception
                        .tracking
                        .strip_prefix(&format!("https://github.com/{repository}/{kind}/"))
                        .is_some_and(|number| {
                            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                        })
                })
            }),
            "first-party exception tracking must identify an upstream or Kingfisher issue or pull request"
        );
        for id in exception.rule_ids {
            ensure!(
                exception_rule_ids.contains(&id),
                "exception references unknown first-party rule {id}"
            );
            let record = json!({
                "provider": "kingfisher",
                "role": "first-party-detector-exception",
                "sources": [FIRST_PARTY_RULES],
                "license": "Apache-2.0",
                "reason": exception.reason,
                "upstream": exception.upstream,
                "tracking": exception.tracking,
                "removal_condition": exception.removal_condition,
            });
            ensure!(
                provenance.insert(id.clone(), record).is_none(),
                "duplicate first-party exception for {id}"
            );
        }
    }
    for id in &exception_rule_ids {
        ensure!(provenance.contains_key(id), "first-party rule {id} requires a reviewed exception");
    }
    for (rel_path, contents) in provider_files {
        let parsed: ProviderRuleFile = yaml_serde::from_str(contents)
            .with_context(|| format!("invalid first-party provider rule file {rel_path}"))?;
        ensure!(
            !parsed.rules.is_empty(),
            "first-party provider rule file {rel_path} contains no rules"
        );
        for rule in parsed.rules {
            let id = validate_first_party_rule(&rule, &imported_ids)?;
            ensure!(rules.insert(id.clone(), rule).is_none(), "duplicate first-party rule ID {id}");
            let record = json!({
                "provider": "kingfisher",
                "role": "first-party-provider-rule",
                "sources": [rel_path],
                "license": "Apache-2.0",
            });
            ensure!(
                provenance.insert(id.clone(), record).is_none(),
                "duplicate provenance entry for {id}"
            );
        }
    }
    for (id, rule) in &rules {
        if let Some(dependencies) = rule["depends_on_rule"].as_sequence() {
            for dep in dependencies {
                let dep_id = dep["rule_id"].as_str().with_context(|| {
                    format!("first-party rule {id} has dependency without rule_id")
                })?;
                ensure!(
                    rules.contains_key(dep_id) || imported_ids.contains(dep_id),
                    "first-party rule {id} depends on unknown rule {dep_id}"
                );
            }
        }
    }
    // Emit only runtime rule data; exception metadata stays in the per-rule provenance manifest.
    let yaml = yaml_serde::to_string(&BTreeMap::from([(
        "rules",
        rules.into_values().collect::<Vec<_>>(),
    )]))?;
    Ok((yaml, provenance))
}

fn betterleaks_rule_references(
    contents: &str,
    permalink: &str,
) -> Result<BTreeMap<String, String>> {
    #[derive(Deserialize)]
    struct SourceConfig {
        rules: Vec<toml::Spanned<SourceRule>>,
    }

    #[derive(Deserialize)]
    struct SourceRule {
        id: String,
    }

    let source: SourceConfig =
        toml::from_str(contents).context("could not locate Betterleaks source rules")?;
    let newlines: Vec<_> = contents.match_indices('\n').map(|(offset, _)| offset).collect();
    let line = |offset| newlines.partition_point(|newline| *newline < offset) + 1;
    let mut references = BTreeMap::new();
    for (index, rule) in source.rules.iter().enumerate() {
        // Table spans locate the opening header. Nested tables belong to the
        // same rule, so follow the archived source to the next rule header.
        let start = rule.span().start;
        let end = source.rules.get(index + 1).map_or(contents.len(), |next| next.span().start);
        let last = start + contents[start..end].trim_end().len() - 1;
        let reference = format!("{permalink}#L{}-L{}", line(start), line(last));
        let id = &rule.get_ref().id;
        ensure!(references.insert(id.clone(), reference).is_none(), "duplicate source rule {id}");
    }
    Ok(references)
}

fn rule_provenance(
    betterleaks: &str,
    veles: &str,
    betterleaks_url: &str,
    betterleaks_references: &BTreeMap<String, String>,
    veles_config: &yaml_serde::Value,
) -> Result<BTreeMap<String, Value>> {
    let plugin_ids = veles_config["rules"].as_sequence().context("missing Veles selections")?;
    let mut result = BTreeMap::new();
    for (provider, yaml) in [("betterleaks", betterleaks), ("veles", veles)] {
        let parsed: yaml_serde::Value = yaml_serde::from_str(yaml)?;
        for rule in parsed["rules"].as_sequence().context("missing generated rules")? {
            let id = rule["id"].as_str().context("missing generated rule ID")?;
            ensure!(
                rule["references"].as_sequence().is_some_and(|references| !references.is_empty()),
                "generated rule {id} requires source references"
            );
            let record = if provider == "betterleaks" {
                let upstream_id =
                    id.strip_prefix("betterleaks.").context("invalid Betterleaks ID")?;
                if let Some(reference) = betterleaks_references.get(upstream_id) {
                    json!({"provider": provider, "upstream_rule_id": upstream_id,
                        "source_permalink": reference, "sources": [betterleaks_url]})
                } else {
                    // This operational helper is authored by Kingfisher, not the upstream catalog.
                    ensure!(upstream_id == "aws-session-token", "unmapped generated rule {id}");
                    json!({"provider": "kingfisher", "upstream_rule_id": null,
                        "sources": ["crates/kingfisher-rules/build_support/betterleaks.rs"],
                        "role": "AWS STS session-token operational helper"})
                }
            } else {
                let unqualified = id.strip_prefix("veles.").context("invalid Veles ID")?;
                let plugin = plugin_ids
                    .iter()
                    .filter_map(yaml_serde::Value::as_str)
                    .filter(|plugin| {
                        unqualified == *plugin || unqualified.starts_with(&format!("{plugin}-"))
                    })
                    .max_by_key(|plugin| plugin.len())
                    .context("unmapped Veles rule")?;
                json!({"provider": provider, "upstream_plugin_id": plugin,
                    "generated_helper": unqualified != plugin,
                    "sources": serde_json::to_value(&rule["references"])?})
            };
            ensure!(result.insert(id.to_string(), record).is_none(), "duplicate generated ID {id}");
        }
    }
    Ok(result)
}

#[cfg(feature = "refresh")]
const ALLOWED_UPSTREAM_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "openaipublic.blob.core.windows.net",
    "creativecommons.org",
];

#[cfg(feature = "refresh")]
fn is_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (b & 0b1100_0000) == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            let is_benchmarking = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0;
            let is_6to4 = seg[0] == 0x2002;
            let is_global_unicast = (seg[0] & 0xe000) == 0x2000;
            is_global_unicast
                && !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && !is_doc
                && !is_benchmarking
                && !is_teredo
                && !is_6to4
        }
    }
}

#[cfg(feature = "refresh")]
fn validate_download_url_syntax(url: &reqwest::Url) -> Result<(&str, u16)> {
    ensure!(url.scheme() == "https", "refusing non-HTTPS source URL: {url}");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "refusing source URL with userinfo: {url}"
    );
    let port = url.port_or_known_default().context("source URL lacks port")?;
    ensure!(port == 443, "refusing source URL on non-443 port {port}: {url}");
    let host = url.host_str().context("source URL lacks host")?;
    ensure!(
        ALLOWED_UPSTREAM_HOSTS.iter().any(|allowed| host.eq_ignore_ascii_case(allowed)),
        "refusing source URL outside allowed upstream hosts: {host}"
    );
    Ok((host, port))
}

#[cfg(feature = "refresh")]
fn validate_download_target(url: &reqwest::Url) -> Result<()> {
    use std::net::ToSocketAddrs;

    let (host, port) = validate_download_url_syntax(url)?;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve source host {host}"))?
        .collect();
    ensure!(!addrs.is_empty(), "source host {host} resolved to no addresses");
    for addr in addrs {
        ensure!(
            is_global_ip(addr.ip()),
            "refusing non-public resolved address {} for source host {host}",
            addr.ip()
        );
    }
    Ok(())
}

#[cfg(feature = "refresh")]
fn download(url: &str, optional: bool) -> Result<Option<String>> {
    download_with_validator(url, optional, validate_download_target)
}

#[cfg(feature = "refresh")]
struct PublicOnlyDnsResolver;

#[cfg(feature = "refresh")]
impl reqwest::dns::Resolve for PublicOnlyDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            use std::net::ToSocketAddrs;

            let addrs: Vec<_> = (host.as_str(), 0)
                .to_socket_addrs()
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("source host {host} resolved to no addresses"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if !is_global_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing non-public resolved address {} for source host {host}",
                            addr.ip()
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(feature = "refresh")]
fn download_with_validator<F>(
    url: &str,
    optional: bool,
    validate_target: F,
) -> Result<Option<String>>
where
    F: Fn(&reqwest::Url) -> Result<()>,
{
    use std::io::Read;
    use std::sync::{Arc, LazyLock};

    use reqwest::{Certificate, StatusCode, Url, blocking::Client, redirect::Policy};

    const MAX_REDIRECTS: usize = 10;

    static CLIENT: LazyLock<Result<Client, reqwest::Error>> = LazyLock::new(|| {
        // Keep the Mozilla root set used by the original downloader.
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|root| Certificate::from_der(root.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        Client::builder()
            .tls_backend_rustls()
            .tls_certs_only(roots)
            .user_agent("kingfisher-rule-bundle")
            .redirect(Policy::none())
            .referer(false)
            .no_proxy()
            .dns_resolver(Arc::new(PublicOnlyDnsResolver))
            .timeout(None)
            // Cargo can enable decompression elsewhere in the workspace. Pinned
            // inputs must arrive byte-for-byte, including gzip source archives.
            .no_gzip()
            .no_deflate()
            .no_zstd()
            .build()
    });

    eprintln!("Fetching {url}");
    let client =
        CLIENT.as_ref().map_err(|error| anyhow::anyhow!("build source downloader: {error}"))?;
    let mut current_url = Url::parse(url).with_context(|| format!("invalid source URL: {url}"))?;
    let mut hops = 0usize;
    let mut response = loop {
        validate_target(&current_url)?;
        let resp = client
            .get(current_url.clone())
            .send()
            .with_context(|| format!("failed to fetch {current_url}"))?;
        let status = resp.status();
        if status.is_redirection() {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .with_context(|| format!("failed to fetch {url}: unresolved redirect ({status})"))?
                .to_str()
                .context("redirect Location header is not valid ASCII")?;
            ensure!(
                hops < MAX_REDIRECTS,
                "failed to fetch {url}: exceeded {MAX_REDIRECTS} redirects"
            );
            current_url = current_url
                .join(location)
                .with_context(|| format!("invalid redirect target {location:?}"))?;
            hops += 1;
            continue;
        }
        break resp;
    };
    let status = response.status();
    if optional && status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    response.error_for_status_ref().with_context(|| format!("failed to fetch {url}"))?;

    let mut bytes = Vec::new();
    response.read_to_end(&mut bytes).with_context(|| format!("failed to read {url}"))?;
    if url.ends_with(".gz") {
        return Ok(Some(format!("base64:{}", BASE64.encode(bytes))));
    }
    Ok(Some(String::from_utf8(bytes).with_context(|| format!("non-UTF-8 source {url}"))?))
}

fn decode_archived_source(url: &str, contents: &str) -> Result<Vec<u8>> {
    if url.ends_with(".gz") {
        BASE64
            .decode(
                contents.strip_prefix("base64:").context("binary source lacks base64 encoding")?,
            )
            .context("invalid base64-encoded source archive")
    } else {
        Ok(contents.as_bytes().to_vec())
    }
}

fn digest(bytes: &[u8]) -> String {
    hex_digest(&Sha256::digest(bytes))
}

fn hex_digest(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn encode_tiered_ranks(values: &[u32], out: &mut Vec<u8>) -> Result<()> {
    let mut tiers = vec![0u8; values.len().div_ceil(4)];
    let mut lo = Vec::with_capacity(values.len());
    let mut t1_hi: Vec<u8> = Vec::new();
    let mut t2_hi: Vec<u8> = Vec::new();
    let mut t3_hi: Vec<u8> = Vec::new();
    for (i, &v) in values.iter().enumerate() {
        ensure!(v < 131_072, "cl100k rank {v} exceeds tiered encoding limit");
        lo.push((v & 0xff) as u8);
        let tier = if v < 256 {
            0u8
        } else if v < 4096 {
            t1_hi.push((v >> 8) as u8);
            1u8
        } else if v < 65_536 {
            t2_hi.push((v >> 8) as u8);
            2u8
        } else {
            t3_hi.push(((v - 65_536) >> 8) as u8);
            3u8
        };
        tiers[i >> 2] |= tier << ((i & 3) * 2);
    }
    let mut t1_packed = vec![0u8; t1_hi.len().div_ceil(2)];
    for (i, &nibble) in t1_hi.iter().enumerate() {
        if (i & 1) == 0 {
            t1_packed[i >> 1] |= nibble & 0x0f;
        } else {
            t1_packed[i >> 1] |= (nibble & 0x0f) << 4;
        }
    }
    out.extend_from_slice(&tiers);
    out.extend_from_slice(&lo);
    out.extend_from_slice(&t1_packed);
    out.extend_from_slice(&t2_hi);
    out.extend_from_slice(&t3_hi);
    Ok(())
}

fn compact_vocabulary() -> Result<Vec<u8>> {
    // Decode the pinned dependency's ranks through its public API and reconstruct the upstream
    // text to verify that the compact vocabulary has the same rank assignments.
    let tokenizer = tiktoken_rs::cl100k_base_singleton();
    let mut source_hash = Sha256::new();
    let mut tokens: Vec<Vec<u8>> = Vec::with_capacity(tokenizer_data::MERGEABLE_RANKS as usize);
    for rank in 0..tokenizer_data::MERGEABLE_RANKS {
        let token = tokenizer.decode_bytes(&[rank])?;
        ensure!(!token.is_empty(), "empty cl100k token at rank {rank}");
        source_hash.update(format!("{} {rank}\n", BASE64.encode(&token)));
        tokens.push(token);
    }
    ensure!(
        tokenizer.decode_bytes(&[tokenizer_data::MERGEABLE_RANKS]).is_err(),
        "unexpected cl100k vocabulary rank"
    );
    ensure!(hex_digest(&source_hash.finalize()) == CL100K_SHA256, "cl100k source digest mismatch");

    let base_count = tokenizer_data::BASE_RANKS as usize;
    let merge_count = (tokenizer_data::MERGEABLE_RANKS - tokenizer_data::BASE_RANKS) as usize;
    let mut tok2rank: std::collections::HashMap<&[u8], u32> =
        std::collections::HashMap::with_capacity(tokens.len());
    let mut base_bytes = Vec::with_capacity(base_count);
    for (rank, token) in tokens.iter().enumerate().take(base_count) {
        ensure!(token.len() == 1, "expected single-byte cl100k base token at rank {rank}");
        base_bytes.push(token[0]);
        ensure!(tok2rank.insert(token.as_slice(), rank as u32).is_none(), "duplicate base token");
    }

    let mut lefts = Vec::with_capacity(merge_count);
    let mut rights = Vec::with_capacity(merge_count);
    for (rank, token) in tokens.iter().enumerate().skip(base_count) {
        let mut best: Option<(u32, u32)> = None;
        for split in 1..token.len() {
            if let (Some(&a), Some(&b)) =
                (tok2rank.get(&token[..split]), tok2rank.get(&token[split..]))
            {
                let better = match best {
                    None => true,
                    Some((ba, bb)) => (a + b, a) < (ba + bb, ba),
                };
                if better {
                    best = Some((a, b));
                }
            }
        }
        let (a, b) =
            best.with_context(|| format!("cl100k token at rank {rank} is unsplittable"))?;
        lefts.push(a);
        rights.push(b);
        tok2rank.insert(token.as_slice(), rank as u32);
    }

    let mut bytes = tokenizer_data::MAGIC.to_vec();
    bytes.extend(tokenizer_data::MERGEABLE_RANKS.to_le_bytes());
    bytes.extend_from_slice(&base_bytes);
    encode_tiered_ranks(&lefts, &mut bytes)?;
    encode_tiered_ranks(&rights, &mut bytes)?;

    gzip(&bytes)
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    // GzEncoder uses mtime=0 and no filename, making the archive reproducible.
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn extract_betterleaks_analyze_sources(
    toml_source: &str,
    capabilities_yaml: &str,
) -> Result<BTreeMap<String, String>> {
    #[derive(Deserialize)]
    struct RuleAnalyze {
        id: String,
        #[serde(default)]
        analyze: Option<String>,
    }
    #[derive(Deserialize)]
    struct ConfigAnalyze {
        #[serde(default)]
        rules: Vec<RuleAnalyze>,
    }
    #[derive(Deserialize)]
    struct CapabilityAnalyze {
        #[serde(default)]
        analyze_override: Option<String>,
    }
    #[derive(Deserialize)]
    struct CapabilityOverlayAnalyze {
        #[serde(default)]
        rules: BTreeMap<String, CapabilityAnalyze>,
    }
    let config: ConfigAnalyze = toml::from_str(toml_source)
        .context("failed to read Betterleaks rule analyze sources from TOML")?;
    let mut sources = BTreeMap::new();
    for rule in config.rules {
        if let Some(analyze) = rule.analyze.filter(|s| !s.trim().is_empty()) {
            sources.insert(format!("betterleaks.{}", rule.id), analyze);
        }
    }
    let overlay: CapabilityOverlayAnalyze = yaml_serde::from_str(capabilities_yaml)
        .context("failed to read Betterleaks analyze overrides from capability overlay")?;
    for (rule_id, cap) in overlay.rules {
        if let Some(analyze) = cap.analyze_override.filter(|s| !s.trim().is_empty()) {
            sources.insert(format!("betterleaks.{rule_id}"), analyze);
        }
    }
    Ok(sources)
}

fn compact_betterleaks_program(program: &mut Value, analyze_source: Option<&str>) {
    let Some(obj) = program.as_object_mut() else {
        return;
    };
    let semantics = match obj.get("expr_semantics").and_then(Value::as_str) {
        Some("betterleaks") => betterleaks::BetterleaksExprSemantics::Betterleaks,
        _ => betterleaks::BetterleaksExprSemantics::Legacy,
    };
    if let (Some(source), Some(expr_ast)) =
        (obj.get("source").and_then(Value::as_str).map(str::to_owned), obj.get("expression"))
        && let Ok(mut reparsed) = betterleaks::parse_custom_provider_expression(&source, semantics)
    {
        reparsed.sort_all_objects();
        if &reparsed == expr_ast {
            obj.insert("expression".into(), Value::String(source));
            obj.remove("source");
        }
    }
    if let (Some(src), Some(analyze_ast)) = (analyze_source, obj.get("analyze"))
        && let Ok(mut reparsed) = betterleaks::parse_custom_provider_expression(src, semantics)
    {
        reparsed.sort_all_objects();
        if &reparsed == analyze_ast {
            obj.insert("analyze".into(), Value::String(src.to_owned()));
        }
    }
}

fn is_binary_or(expr: &Value) -> Option<(&Value, &Value)> {
    let obj = expr.as_object()?;
    if obj.get("kind")?.as_str()? == "binary" && obj.get("operator")?.as_str()? == "||" {
        Some((obj.get("left")?, obj.get("right")?))
    } else {
        None
    }
}

fn compact_bundle_value(name: &str, value: &mut Value, analyze_sources: &BTreeMap<String, String>) {
    let Some(root) = value.as_object_mut() else {
        return;
    };
    let Some(rules) = root.get_mut("rules").and_then(Value::as_array_mut) else {
        return;
    };

    for rule in rules.iter_mut() {
        let Some(rule_obj) = rule.as_object_mut() else {
            continue;
        };
        let rule_id = rule_obj.get("id").and_then(Value::as_str).map(str::to_owned);
        let analyze_src =
            rule_id.as_deref().and_then(|id| analyze_sources.get(id)).map(String::as_str);
        for (field, analyze) in [("validation", analyze_src), ("revocation", None)] {
            if let Some(entry) = rule_obj.get_mut(field).and_then(Value::as_object_mut)
                && entry.get("type").and_then(Value::as_str) == Some("Betterleaks")
                && let Some(content) = entry.get_mut("content")
            {
                compact_betterleaks_program(content, analyze);
            }
        }
    }

    if name != "betterleaks.yml" {
        return;
    }

    // Hoist the shared Betterleaks global filter out of each rule while preserving exact
    // left-associative `((global || rule) || override)` AST structure on load.
    let global_filter = rules.iter().find_map(|rule| {
        let filter = rule.get("betterleaks_filter")?;
        let (left, _) = is_binary_or(filter)?;
        // If `left` is itself `gf || rule_f`, use the deeper `gf`; otherwise check whether
        // `left` matches exact filters across the catalog.
        if rules.iter().any(|other| other.get("betterleaks_filter") == Some(left)) {
            Some(left.clone())
        } else {
            None
        }
    });
    let Some(global_filter) = global_filter else {
        return;
    };

    let mut skip_ids = Vec::new();
    let mut suffixes = serde_json::Map::new();
    let mut can_hoist_all = true;
    for rule in rules.iter() {
        let Some(filter) = rule.get("betterleaks_filter") else {
            continue;
        };
        if filter == &global_filter {
            continue;
        }
        if let Some((left, _)) = is_binary_or(filter) {
            if left == &global_filter {
                continue;
            }
            if let Some((inner_left, _)) = is_binary_or(left)
                && inner_left == &global_filter
            {
                continue;
            }
        }
        can_hoist_all = false;
        break;
    }
    if !can_hoist_all {
        return;
    }

    for rule in rules.iter_mut() {
        let Some(rule_obj) = rule.as_object_mut() else {
            continue;
        };
        let Some(rule_id) = rule_obj.get("id").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        let Some(filter) = rule_obj.remove("betterleaks_filter") else {
            skip_ids.push(Value::String(rule_id));
            continue;
        };
        if filter == global_filter {
            continue;
        }
        if let Some((left, right)) = is_binary_or(&filter) {
            if left == &global_filter {
                rule_obj.insert("betterleaks_filter".into(), right.clone());
                continue;
            }
            if let Some((inner_left, inner_right)) = is_binary_or(left)
                && inner_left == &global_filter
            {
                rule_obj.insert("betterleaks_filter".into(), inner_right.clone());
                suffixes.insert(rule_id, right.clone());
                continue;
            }
        }
        rule_obj.insert("betterleaks_filter".into(), filter);
    }

    root.insert("betterleaks_global_filter".into(), global_filter);
    if !skip_ids.is_empty() {
        root.insert("betterleaks_skip_global_filter".into(), Value::Array(skip_ids));
    }
    if !suffixes.is_empty() {
        root.insert("betterleaks_filter_suffixes".into(), Value::Object(suffixes));
    }
}

fn rule_bundle(
    files: &[(&str, &str)],
    analyze_sources: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let mut bytes = b"KFRULES\x01".to_vec();
    for (name, contents) in files {
        // Store compact JSON (valid YAML 1.2) inside the embedded bundle so it compresses
        // smaller, uses less cached memory, and deserializes faster while keeping the
        // checked-in generated/rules/*.yml files human-readable.
        let mut value: Value = yaml_serde::from_str(contents)
            .with_context(|| format!("invalid YAML while bundling {name}"))?;
        // Workspace dependencies may enable serde_json's preserve_order feature; keep canonical
        // key ordering identical in both standalone and workspace builds.
        value.sort_all_objects();
        compact_bundle_value(name, &mut value, analyze_sources);
        value.sort_all_objects();
        let compact = serde_json::to_vec(&value)
            .with_context(|| format!("failed to compact rule bundle entry {name}"))?;
        bytes.extend(u32::try_from(name.len())?.to_le_bytes());
        bytes.extend(u64::try_from(compact.len())?.to_le_bytes());
        bytes.extend(name.as_bytes());
        bytes.extend_from_slice(&compact);
    }
    bytes.extend(0_u32.to_le_bytes());
    gzip(&bytes)
}

#[cfg(all(test, feature = "refresh"))]
mod download_tests {
    use std::{
        io::BufRead as _,
        net::{SocketAddr, TcpListener, TcpStream},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc::{self, Receiver},
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    use super::*;

    struct DownloadServer {
        address: SocketAddr,
        requests: Receiver<String>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl DownloadServer {
        fn new(responses: Vec<Vec<u8>>) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let (sender, requests) = mpsc::channel();
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = Arc::clone(&stop);
            let worker = thread::spawn(move || {
                for response in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    if worker_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                    let mut request = String::new();
                    loop {
                        let mut line = String::new();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        request.push_str(&line);
                        assert!(request.len() <= 16 * 1024);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    sender.send(request).unwrap();
                    stream.write_all(&response).unwrap();
                }
            });
            Self { address, requests, stop, worker: Some(worker) }
        }

        fn url(&self, path: &str) -> String {
            format!("http://{}{path}", self.address)
        }

        fn request(&self) -> String {
            self.requests.recv_timeout(Duration::from_secs(5)).unwrap()
        }
    }

    impl Drop for DownloadServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            // Wake a fixture still waiting for a request if the client failed early.
            let _ = TcpStream::connect(self.address);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn download_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str("\r\n");
        let mut response = response.into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn download_local(url: &str, optional: bool) -> Result<Option<String>> {
        download_with_validator(url, optional, |_| Ok(()))
    }

    #[test]
    fn download_text_preserves_bytes_and_sets_user_agent() {
        let text = "pinned source: café\n";
        let server = DownloadServer::new(vec![download_response(200, &[], text.as_bytes())]);
        assert_eq!(
            download_local(&server.url("/rules.yml"), false).unwrap().as_deref(),
            Some(text)
        );
        let request = server.request().to_ascii_lowercase();
        assert!(request.starts_with("get /rules.yml http/1.1\r\n"), "{request}");
        assert!(request.contains("\r\nuser-agent: kingfisher-rule-bundle\r\n"), "{request}");
    }

    #[test]
    fn download_archive_preserves_raw_content_encoded_bytes() {
        let archive = gzip(b"pinned binary source\n").unwrap();
        let response = download_response(200, &[("Content-Encoding", "gzip")], &archive);
        let server = DownloadServer::new(vec![response]);
        let downloaded = download_local(&server.url("/source.gz"), false).unwrap().unwrap();
        assert_eq!(downloaded, format!("base64:{}", BASE64.encode(&archive)));
        assert_eq!(decode_archived_source("source.gz", &downloaded).unwrap(), archive);
        assert!(!server.request().to_ascii_lowercase().contains("\r\naccept-encoding:"));
    }

    #[test]
    fn download_rejects_non_utf8_text() {
        let server = DownloadServer::new(vec![download_response(200, &[], &[0xff, 0xfe])]);
        let error = download_local(&server.url("/rules.yml"), false).unwrap_err();
        assert!(error.to_string().contains("non-UTF-8 source"), "{error:#}");
    }

    #[test]
    fn download_ignores_only_optional_404() {
        let responses = [404, 404, 403, 500]
            .into_iter()
            .map(|status| download_response(status, &[], b"unavailable"))
            .collect();
        let server = DownloadServer::new(responses);
        let url = server.url("/NOTICE");
        assert_eq!(download_local(&url, true).unwrap(), None);
        assert!(download_local(&url, false).is_err());
        assert!(download_local(&url, true).is_err());
        assert!(download_local(&url, true).is_err());
    }

    #[test]
    fn download_follows_up_to_ten_redirects() {
        let redirect = download_response(302, &[("Location", "/next")], b"");
        let mut responses = vec![redirect; 10];
        responses.push(download_response(200, &[], b"pinned source"));
        let server = DownloadServer::new(responses);
        assert_eq!(
            download_local(&server.url("/original"), false).unwrap().as_deref(),
            Some("pinned source")
        );
        assert!(server.request().starts_with("GET /original HTTP/1.1\r\n"));
        for _ in 0..10 {
            assert!(server.request().starts_with("GET /next HTTP/1.1\r\n"));
        }
    }

    #[test]
    fn download_rejects_more_than_ten_redirects() {
        let redirect = download_response(302, &[("Location", "/next")], b"");
        let server = DownloadServer::new(vec![redirect; 11]);
        assert!(download_local(&server.url("/original"), false).is_err());
        for _ in 0..11 {
            server.request();
        }
    }

    #[test]
    fn download_rejects_redirect_without_destination() {
        let server = DownloadServer::new(vec![download_response(302, &[], b"unresolved redirect")]);
        let error = download_local(&server.url("/original"), true).unwrap_err();
        assert!(error.to_string().contains("unresolved redirect"), "{error:#}");
    }

    #[test]
    fn download_rejects_localhost_and_disallowed_redirect_targets() {
        let server = DownloadServer::new(vec![download_response(
            302,
            &[("Location", "https://169.254.169.254/latest/meta-data/")],
            b"",
        )]);
        // Direct production download refuses non-HTTPS / loopback immediately.
        assert!(download(&server.url("/original"), false).is_err());
        // Redirect target validation refuses non-allowlisted / metadata hosts on follow-up hops.
        let error = download_with_validator(&server.url("/original"), false, |target| {
            if target.host_str() == Some("127.0.0.1") {
                Ok(())
            } else {
                validate_download_target(target)
            }
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("outside allowed upstream hosts"),
            "unexpected redirect error: {error:#}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn betterleaks_references_pin_the_rule_and_include_overlay_sources() {
        let source = r#"title = 'Example'
[[rules]]
id = 'first'
regex = 'fixture_([A-Za-z]+)'
validate = '''
{"result": "unknown"}
'''
[[rules]]
id = 'second'
regex = 'another_([A-Za-z]+)'
"#;
        let permalink =
            "https://github.com/betterleaks/betterleaks/blob/revision/config/betterleaks.toml";
        let references = betterleaks_rule_references(source, permalink).unwrap();
        assert_eq!(references["first"], format!("{permalink}#L2-L7"));
        assert_eq!(references["second"], format!("{permalink}#L8-L10"));

        let overlay =
            "version: 1\nrules:\n  first:\n    references: [https://example.invalid/api]\n";
        let yaml =
            betterleaks::import_config_with_references(source, permalink, overlay, &references)
                .unwrap();
        let rules: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(rules["rules"][0]["references"][0].as_str(), Some(references["first"].as_str()));
        assert_eq!(
            rules["rules"][0]["references"][1].as_str(),
            Some("https://example.invalid/api")
        );
        assert_eq!(
            rules["rules"][1]["references"][0].as_str(),
            Some(references["second"].as_str())
        );
    }

    #[cfg(not(feature = "refresh"))]
    #[test]
    fn refresh_requires_the_download_feature() {
        let root = tempfile::tempdir().unwrap();
        let error = generate(root.path(), Some("--refresh")).unwrap_err();
        assert!(error.to_string().starts_with("--refresh requires the refresh Cargo feature"));
    }

    const FIRST_PARTY_FIXTURE: &str = r#"
rules:
  - id: kingfisher.connection-string.password.test
    name: Connection string password
    pattern: 'Host=[^;]+;Password=([^;]+);'
    examples: ['Host=db.example.com;Password=swordfish;']
    negative_examples: ['Password=swordfish;']
    references: [https://www.npgsql.org/doc/connection-string-parameters.html]
exceptions:
  - rule_ids: [kingfisher.connection-string.password.test]
    reason: Restore focused compatibility coverage unavailable in the pinned upstream.
    upstream: https://github.com/betterleaks/betterleaks
    tracking: https://github.com/mongodb/kingfisher/issues/558
    removal_condition: Replace when a reviewed immutable Betterleaks pin includes the focused detector.
"#;

    #[test]
    fn first_party_metadata_is_recorded_without_expanding_runtime_yaml() {
        let (yaml, provenance) = first_party_rules(FIRST_PARTY_FIXTURE, &[], &[]).unwrap();
        let parsed: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(parsed.as_mapping().unwrap().len(), 1);
        assert_eq!(parsed["rules"].as_sequence().unwrap().len(), 1);
        let record = &provenance["kingfisher.connection-string.password.test"];
        assert_eq!(record["provider"], "kingfisher");
        assert_eq!(record["role"], "first-party-detector-exception");
        assert_eq!(record["sources"], json!([FIRST_PARTY_RULES]));
        assert_eq!(record["license"], "Apache-2.0");
        assert!(record["reason"].as_str().unwrap().contains("focused compatibility"));
        assert!(record["removal_condition"].as_str().unwrap().contains("Betterleaks"));
    }

    #[test]
    fn first_party_provider_rules_merge_and_validate_dependencies() {
        let provider_fixture = r#"rules:
  - name: Example provider token
    id: kingfisher.example-provider-token
    pattern: 'ex_[A-Za-z0-9]{16}'
    min_entropy: 3.0
    confidence: medium
    examples: ['ex_AbCdEfGh12345678']
    negative_examples: ['ex_short']
    references: ['https://example.com/docs']
    depends_on_rule:
      - rule_id: kingfisher.example-provider-host
        variable: HOST
  - name: Example provider host
    id: kingfisher.example-provider-host
    pattern: 'HOST=(https://example\.com)'
    visible: false
    confidence: medium
    examples: ['HOST=https://example.com']
    negative_examples: ['HOST=http://other.invalid']
    references: ['https://example.com/docs']
"#;
        let provider_files =
            vec![("custom-rules/llm-providers/example.yml".to_string(), provider_fixture.into())];
        let (yaml, provenance) =
            first_party_rules(FIRST_PARTY_FIXTURE, &provider_files, &[]).unwrap();
        let parsed: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(parsed["rules"].as_sequence().unwrap().len(), 3);
        let record = &provenance["kingfisher.example-provider-token"];
        assert_eq!(record["provider"], "kingfisher");
        assert_eq!(record["role"], "first-party-provider-rule");
        assert_eq!(record["sources"], json!(["custom-rules/llm-providers/example.yml"]));
        assert_eq!(record["license"], "Apache-2.0");

        let broken_dep = provider_fixture.replace(
            "rule_id: kingfisher.example-provider-host",
            "rule_id: kingfisher.missing-helper",
        );
        let broken_files = vec![("custom-rules/llm-providers/example.yml".to_string(), broken_dep)];
        let error = first_party_rules(FIRST_PARTY_FIXTURE, &broken_files, &[]).unwrap_err();
        assert!(error.to_string().contains("depends on unknown rule"), "{error:#}");
    }

    #[test]
    fn first_party_exceptions_fail_closed_on_incomplete_metadata() {
        let baseline: yaml_serde::Value = yaml_serde::from_str(FIRST_PARTY_FIXTURE).unwrap();
        for field in ["reason", "tracking", "removal_condition"] {
            let mut source = baseline.clone();
            source["exceptions"][0][field] = yaml_serde::Value::String("  ".into());
            let error =
                first_party_rules(&yaml_serde::to_string(&source).unwrap(), &[], &[]).unwrap_err();
            assert!(error.to_string().contains(field), "{field}: {error:#}");
        }
        for (field, value) in [
            ("upstream", "https://example.com/catalog"),
            ("tracking", "https://github.com/mongodb/kingfisher/issues/"),
        ] {
            let mut source = baseline.clone();
            source["exceptions"][0][field] = yaml_serde::Value::String(value.into());
            assert!(first_party_rules(&yaml_serde::to_string(&source).unwrap(), &[], &[]).is_err());
        }
        let mut missing = baseline.clone();
        missing["exceptions"][0].as_mapping_mut().unwrap().remove("reason");
        assert!(first_party_rules(&yaml_serde::to_string(&missing).unwrap(), &[], &[]).is_err());
        let mut unreviewed = baseline;
        unreviewed["exceptions"] = yaml_serde::Value::Sequence(Vec::new());
        let error =
            first_party_rules(&yaml_serde::to_string(&unreviewed).unwrap(), &[], &[]).unwrap_err();
        assert!(error.to_string().contains("requires a reviewed exception"));
    }

    #[test]
    fn first_party_ids_and_exception_ownership_are_unique() {
        let baseline: yaml_serde::Value = yaml_serde::from_str(FIRST_PARTY_FIXTURE).unwrap();
        for (field, expected) in [
            ("rules", "duplicate first-party rule ID"),
            ("exceptions", "duplicate first-party exception"),
        ] {
            let mut source = baseline.clone();
            let first = source[field][0].clone();
            source[field].as_sequence_mut().unwrap().push(first);
            let error =
                first_party_rules(&yaml_serde::to_string(&source).unwrap(), &[], &[]).unwrap_err();
            assert!(error.to_string().contains(expected), "{error:#}");
        }
        let mut unknown = baseline;
        unknown["exceptions"][0]["rule_ids"][0] =
            yaml_serde::Value::String("kingfisher.unknown".into());
        let error =
            first_party_rules(&yaml_serde::to_string(&unknown).unwrap(), &[], &[]).unwrap_err();
        assert!(error.to_string().contains("unknown first-party rule"));
        let error = first_party_rules(
            FIRST_PARTY_FIXTURE,
            &[],
            &["rules: [{id: kingfisher.connection-string.password.test}]"],
        )
        .unwrap_err();
        assert!(error.to_string().contains("overlaps imported rule"));
    }

    #[test]
    fn first_party_rules_require_namespaced_content_detectors_and_examples() {
        let baseline: yaml_serde::Value = yaml_serde::from_str(FIRST_PARTY_FIXTURE).unwrap();
        for id in ["custom.password", "kingfisher.", "kingfisher..password", "kingfisher.Bad"] {
            let mut source = baseline.clone();
            source["rules"][0]["id"] = yaml_serde::Value::String(id.into());
            let error =
                first_party_rules(&yaml_serde::to_string(&source).unwrap(), &[], &[]).unwrap_err();
            assert!(error.to_string().contains("namespace"), "{error:#}");
        }
        for field in ["pattern", "examples", "negative_examples"] {
            let mut source = baseline.clone();
            source["rules"][0].as_mapping_mut().unwrap().remove(field);
            assert!(first_party_rules(&yaml_serde::to_string(&source).unwrap(), &[], &[]).is_err());
        }
    }

    fn fixture() -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let manifest_path = format!("{GENERATED}/provenance.json");
        let manifest: Value =
            serde_json::from_slice(&fs::read(root.join(&manifest_path)).unwrap()).unwrap();
        let paths = manifest["generator_input_sha256"]
            .as_object()
            .unwrap()
            .keys()
            .chain(manifest["artifact_sha256"].as_object().unwrap().keys())
            .chain(std::iter::once(&manifest_path));
        for path in paths {
            let target = fixture.path().join(path);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(root.join(path), target).unwrap();
        }
        fixture
    }

    #[test]
    fn generated_bundle_is_current() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        generate(root, Some("--check")).unwrap();
    }

    #[test]
    fn check_rejects_corrupt_bundle_without_repairing_it() {
        let fixture = fixture();
        let path = fixture.path().join(format!("{GENERATED}/builtin-rules.gz"));
        fs::write(&path, b"corrupt bundle").unwrap();
        let error = generate(fixture.path(), Some("--check")).unwrap_err();
        assert!(error.to_string().contains("stale generated artifacts"), "{error:#}");
        assert_eq!(fs::read(path).unwrap(), b"corrupt bundle");
    }

    #[test]
    fn check_rejects_obsolete_service_files_without_removing_them() {
        let fixture = fixture();
        let path = fixture.path().join(format!("{GENERATED}/rules/betterleaks/obsolete.yml"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"rules: []\n").unwrap();
        let error = generate(fixture.path(), Some("--check")).unwrap_err();
        assert!(error.to_string().contains("obsolete generated rule files"));
        assert!(path.exists());
        generate(fixture.path(), None).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn missing_archived_source_fails_without_fetching() {
        let fixture = fixture();
        let path = fixture.path().join(format!("{GENERATED}/upstream-sources.json.gz"));
        let mut sources: Sources =
            serde_json::from_reader(GzDecoder::new(fs::File::open(&path).unwrap())).unwrap();
        let url = sources.keys().find(|url| url.ends_with("list.go")).unwrap().clone();
        sources.remove(&url);
        fs::write(path, gzip(&serde_json::to_vec(&sources).unwrap()).unwrap()).unwrap();
        let error = generate(fixture.path(), Some("--check")).unwrap_err();
        assert!(format!("{error:#}").contains("missing archived input"));
    }

    #[test]
    fn read_provider_rule_dir_sorts_yaml_files_and_ignores_non_yaml() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("custom-rules/pack");
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("b.yml"), "rules: []\n").unwrap();
        fs::write(dir.join("a.yaml"), "rules: []\n").unwrap();
        fs::write(dir.join("README.md"), "# docs\n").unwrap();
        fs::write(dir.join("tests/nested.yml"), "rules: []\n").unwrap();

        let entries = read_provider_rule_dir(root.path(), "custom-rules/pack").unwrap();
        let paths: Vec<&str> = entries.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, vec!["custom-rules/pack/a.yaml", "custom-rules/pack/b.yml"]);

        let empty = root.path().join("custom-rules/empty");
        fs::create_dir_all(&empty).unwrap();
        assert!(read_provider_rule_dir(root.path(), "custom-rules/empty").is_err());
    }

    #[cfg(feature = "refresh")]
    #[test]
    fn download_url_and_ip_validation_rejects_unsafe_targets() {
        use std::net::IpAddr;

        for allowed in [
            "https://raw.githubusercontent.com/betterleaks/betterleaks/abc/config/betterleaks.toml",
            "https://github.com/rust-bitcoin/rust-bip39/blob/abc/src/language/english.rs",
            "https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken",
            "https://creativecommons.org/licenses/by-sa/4.0/legalcode.txt",
        ] {
            let parsed = reqwest::Url::parse(allowed).unwrap();
            assert!(validate_download_url_syntax(&parsed).is_ok(), "{allowed}");
        }

        for rejected in [
            "http://raw.githubusercontent.com/betterleaks/betterleaks/abc/file",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/secret",
            "https://attacker.example/file",
            "https://raw.githubusercontent.com:8443/file",
            "https://user:pass@raw.githubusercontent.com/file",
            "https://raw.githubusercontent.com.attacker.example/file",
        ] {
            let parsed = reqwest::Url::parse(rejected).unwrap();
            assert!(validate_download_url_syntax(&parsed).is_err(), "{rejected}");
        }

        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_global_ip(ip), "{blocked}");
        }
        assert!(is_global_ip("140.82.112.4".parse().unwrap()));
        assert!(is_global_ip("2606:50c0:8000::154".parse().unwrap()));
    }
}
