use kingfisher_scanner::validation::bson_lite::encode_json_object_to_bson;

use super::*;

impl DetailsReporter {
    pub(super) fn bson_format_dyn(
        &self,
        writer: &mut dyn std::io::Write,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        let envelope = self.build_report_records(args)?;
        for record in envelope.findings {
            let bytes = encode_json_object_to_bson(&record.to_json())?;
            writer.write_all(&bytes)?;
        }

        if let Some(access_map) = envelope.access_map {
            let val =
                serde_json::Value::Array(access_map.iter().map(AccessMapEntry::to_json).collect());
            let bytes = encode_json_object_to_bson(&serde_json::json!({ "access_map": val }))?;
            writer.write_all(&bytes)?;
        }
        if let Some(audit) = envelope.audit {
            let bytes =
                encode_json_object_to_bson(&serde_json::json!({ "audit": audit.to_json() }))?;
            writer.write_all(&bytes)?;
        }
        Ok(())
    }

    /// Formats findings as BSON and writes them to the provided writer.
    pub fn bson_format<W: std::io::Write>(
        &self,
        mut writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        self.bson_format_dyn(&mut writer, args)
    }
}
