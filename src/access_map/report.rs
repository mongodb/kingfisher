use std::io::Write;
use std::path::Path;

use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::{Compression, write::GzEncoder};

use super::AccessMapResult;

fn report_template() -> &'static str {
    crate::embedded_assets::asset_str(crate::embedded_assets::ASSET_ACCESS_MAP_REPORT_HTML)
}

/// Generate a standalone HTML report with a simple, collapsible tree view (no D3 dependency).
pub fn generate_html_report_multi(results: &[AccessMapResult], path: &Path) -> Result<()> {
    let html = render_html_report_multi(results)?;
    std::fs::write(path, html)?;
    Ok(())
}

/// Render a standalone HTML report for a collection of access-map results.
pub fn render_html_report_multi(results: &[AccessMapResult]) -> Result<String> {
    let val = serde_json::Value::Array(results.iter().map(AccessMapResult::to_json).collect());
    let json = kingfisher_core::json_de::to_json_string(&val, false)?;
    let compressed = gzip_base64(&json)?;
    Ok(build_html(&json, &compressed))
}

fn gzip_base64(json_str: &str) -> Result<String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(json_str.as_bytes())?;
    let compressed = encoder.finish()?;
    Ok(BASE64_STANDARD.encode(compressed))
}

fn build_html(json_str: &str, compressed_json_b64: &str) -> String {
    let mut template = report_template().replace("REPLACE_COMPRESSED_JSON", compressed_json_b64);
    let uncompressed_len = json_str.len().to_string();
    template = template.replace("REPLACE_UNCOMPRESSED_LEN", &uncompressed_len);
    template
}
