//! Shared-dictionary XZ bundle for embedded CLI report, viewer, and AWS partition text assets.
use std::{io::Read, ops::Range, sync::OnceLock};

use anyhow::{Context, Result, anyhow};
use lzma_rust2::XzReader;

pub(crate) const BUNDLE_MAGIC: &[u8] = b"KFASS\x01";

pub(crate) const ASSET_PARTITIONS_JSON: usize = 0;
pub(crate) const ASSET_ACCESS_MAP_REPORT_HTML: usize = 1;
pub(crate) const ASSET_FINDING_FILTERS_JS: usize = 2;
pub(crate) const ASSET_HTML_REPORT_CSS: usize = 3;
pub(crate) const ASSET_HTML_TABLE_JS: usize = 4;
pub(crate) const ASSET_VIEWER_INDEX_HTML: usize = 5;
pub(crate) const ASSET_VIEWER_INVESTIGATION_DEMO_JSON: usize = 6;
pub(crate) const ASSET_VIEWER_SAMPLE_REPORT_JSON: usize = 7;
pub(crate) const ASSET_CLI_HELP_JSON: usize = 8;
pub(crate) const ASSET_COUNT: usize = 9;

static COMPRESSED_ASSETS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bin-assets.xz"));

#[derive(Debug)]
pub(crate) struct AssetBundle {
    data: Box<[u8]>,
    ranges: Box<[Range<usize>]>,
}

impl AssetBundle {
    pub(crate) fn get(&self, slot: usize) -> &[u8] {
        &self.data[self.ranges[slot].clone()]
    }
}

static ASSETS: OnceLock<AssetBundle> = OnceLock::new();

fn all_assets() -> &'static AssetBundle {
    ASSETS.get_or_init(|| {
        decompress_bundle(COMPRESSED_ASSETS)
            .expect("embedded CLI asset bundle must decompress cleanly")
    })
}

pub(crate) fn asset_bytes(slot: usize) -> &'static [u8] {
    all_assets().get(slot)
}

pub(crate) fn asset_str(slot: usize) -> &'static str {
    std::str::from_utf8(asset_bytes(slot)).expect("embedded CLI text asset must be valid UTF-8")
}

pub(crate) fn decompress_bundle(data: &[u8]) -> Result<AssetBundle> {
    let mut decoded = Vec::new();
    let mut slice = data;
    let mut reader = XzReader::new(&mut slice as &mut dyn Read, true);
    reader.read_to_end(&mut decoded).context("failed to decompress embedded CLI asset bundle")?;

    let decoded = decoded.into_boxed_slice();
    let total = decoded.len();
    let mut offset = 0usize;
    if total < BUNDLE_MAGIC.len() || &decoded[..BUNDLE_MAGIC.len()] != BUNDLE_MAGIC {
        anyhow::bail!("embedded CLI asset bundle has an invalid header");
    }
    offset += BUNDLE_MAGIC.len();

    let mut ranges = Vec::with_capacity(ASSET_COUNT);
    for _ in 0..ASSET_COUNT {
        if total - offset < 4 {
            anyhow::bail!("embedded CLI asset bundle is truncated");
        }
        let len =
            u32::from_le_bytes(decoded[offset..offset + 4].try_into().expect("checked length"))
                as usize;
        offset += 4;
        if total - offset < len {
            anyhow::bail!("embedded CLI asset bundle entry is truncated");
        }
        ranges.push(offset..offset + len);
        offset += len;
    }
    if offset != total {
        return Err(anyhow!("embedded CLI asset bundle has trailing data"));
    }
    Ok(AssetBundle { data: decoded, ranges: ranges.into_boxed_slice() })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use lzma_rust2::{XzOptions, XzWriter};

    use super::*;

    #[test]
    fn decompress_bundle_rejects_trailing_data() {
        let mut raw = BUNDLE_MAGIC.to_vec();
        for _ in 0..ASSET_COUNT {
            raw.extend_from_slice(&0_u32.to_le_bytes());
        }
        raw.push(0);

        let mut encoder = XzWriter::new(Vec::new(), XzOptions::with_preset(1)).unwrap();
        encoder.write_all(&raw).unwrap();
        let compressed = encoder.finish().unwrap();

        let err = decompress_bundle(&compressed).unwrap_err();
        assert!(err.to_string().contains("trailing data"));
    }
}
