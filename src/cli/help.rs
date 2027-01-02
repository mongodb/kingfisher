//! Embedded CLI help rendering from the shared XZ asset bundle (`src/cli/cli-help.json`).
//!
//! Storing help pages compressed inside `bin-assets.xz` keeps ~120 KiB of help strings and
//! ~280 KiB of `clap_derive`/`clap_builder` parser code out of the release binary while
//! preserving exact `-h` / `--help` output for every command and subcommand.

use crate::{
    cli::commands::scan::default_scan_jobs,
    embedded_assets::{ASSET_CLI_HELP_JSON, asset_str},
};

pub fn canonical_top_level(name: &str) -> Option<&'static str> {
    match name {
        "scan" => Some("scan"),
        "redact" => Some("redact"),
        "rules" | "rule" => Some("rules"),
        "validate" => Some("validate"),
        "revoke" => Some("revoke"),
        "blast-radius" | "access-map" | "blast_radius" | "access_map" => Some("blast-radius"),
        "view" => Some("view"),
        "diff" => Some("diff"),
        "config" => Some("config"),
        "update" | "self-update" => Some("update"),
        _ => None,
    }
}

pub fn canonical_scan_subcommand(name: &str) -> Option<&'static str> {
    match name {
        "filesystem" => Some("filesystem"),
        "github" => Some("github"),
        "gitlab" => Some("gitlab"),
        "gitea" => Some("gitea"),
        "bitbucket" => Some("bitbucket"),
        "azure" => Some("azure"),
        "huggingface" => Some("huggingface"),
        "slack" => Some("slack"),
        "teams" => Some("teams"),
        "jira" => Some("jira"),
        "confluence" => Some("confluence"),
        "postman" => Some("postman"),
        "s3" => Some("s3"),
        "gcs" => Some("gcs"),
        "azure-blob" => Some("azure-blob"),
        "docker" => Some("docker"),
        _ => None,
    }
}

pub fn canonical_rules_subcommand(name: &str) -> Option<&'static str> {
    match name {
        "check" => Some("check"),
        "compile-cache" => Some("compile-cache"),
        "prune-cache" => Some("prune-cache"),
        "list" => Some("list"),
        _ => None,
    }
}

pub fn canonical_config_subcommand(name: &str) -> Option<&'static str> {
    match name {
        "init" => Some("init"),
        _ => None,
    }
}

/// Render a help page for the canonical command path (e.g. `&[]`, `&["scan"]`, `&["scan", "github"]`).
pub fn render_help(path: &[&str], long: bool) -> String {
    let flag = if long { "--help" } else { "-h" };
    let key = match path {
        [] => flag.to_owned(),
        _ => format!("{} {flag}", path.join(" ")),
    };
    let parsed: serde_json::Value =
        serde_json::from_slice(asset_str(ASSET_CLI_HELP_JSON).as_bytes())
            .expect("embedded cli-help.json must be valid JSON");
    let raw = parsed
        .get(&key)
        .or_else(|| parsed.get(flag))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Usage: kingfisher <COMMAND>\n");
    let mut rendered = if raw.contains("{jobs}") {
        raw.replace("{jobs}", &default_scan_jobs().to_string())
    } else {
        raw.to_owned()
    };
    if !std::env::consts::EXE_SUFFIX.is_empty() {
        let exe_usage = format!("Usage: kingfisher{} ", std::env::consts::EXE_SUFFIX);
        rendered = rendered.replace("Usage: kingfisher ", &exe_usage);
    }
    rendered
}

pub fn version_string() -> String {
    format!("kingfisher {}\n", env!("CARGO_PKG_VERSION"))
}
