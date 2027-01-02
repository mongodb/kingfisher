use anyhow::{Context, Result, anyhow, bail};
use kingfisher_core::url::Url;
use kingfisher_scanner::validation::{
    http_client::{self, Client, RequestBuilder},
    limits::{self, NetworkLimits},
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

/// A Jira issue with its complete, untyped field map, including custom fields.
#[derive(Serialize, Debug, Clone)]
pub struct JiraIssue {
    #[serde(rename = "self")]
    pub self_link: String,
    pub key: String,
    pub id: String,
    pub fields: BTreeMap<String, serde_json::Value>,
}

impl JiraIssue {
    fn from_value(mut v: Value) -> Result<Self> {
        let obj = v.as_object_mut().ok_or_else(|| anyhow!("expected object for JiraIssue"))?;
        let self_link = obj
            .get("self")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing field `self`"))?
            .to_owned();
        let key = obj
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing field `key`"))?
            .to_owned();
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing field `id`"))?
            .to_owned();
        let raw_fields = match obj.get_mut("fields").map(Value::take) {
            Some(Value::Object(map)) => map,
            _ => bail!("missing object field `fields`"),
        };
        let mut fields = BTreeMap::new();
        for (k, val) in raw_fields {
            fields.insert(k, val);
        }
        Ok(Self { self_link, key, id, fields })
    }

    /// Read a typed field without changing the raw fields in the issue artifact.
    pub fn field<F: DeserializeOwned>(&self, name: &str) -> Option<serde_json::Result<F>> {
        self.fields
            .get(name)
            .map(|value| serde_json::to_vec(value).and_then(|bytes| serde_json::from_slice(&bytes)))
    }

    /// Invalid or absent embedded pages fall back to the comments endpoint.
    pub fn comments(&self) -> Option<JiraComments> {
        self.fields.get("comment").and_then(|v| JiraComments::from_value(v).ok())
    }
}

impl<'de> Deserialize<'de> for JiraIssue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

// Keep the embedded-comment response's existing typed serialization, including
// null optional fields and ISO8601 timestamps. The original comment JSON (and
// arbitrary custom comment properties) remains untouched in JiraIssue::fields;
// responses from the standalone comments endpoint also remain untyped.
#[derive(Serialize, Debug)]
pub struct JiraComments {
    pub comments: Vec<JiraComment>,
    #[serde(rename = "self")]
    pub self_link: String,
    #[serde(rename = "maxResults")]
    pub max_results: u32,
    pub total: u32,
    #[serde(rename = "startAt")]
    pub start_at: u32,
}

impl JiraComments {
    fn from_value(v: &Value) -> Result<Self> {
        let arr = v
            .get("comments")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing field `comments`"))?;
        let mut comments = Vec::with_capacity(arr.len());
        for item in arr {
            comments.push(JiraComment::from_value(item)?);
        }
        Ok(Self {
            comments,
            self_link: crate::util::json_val::str_req(v, "self")?,
            max_results: value_u32_req(v, "maxResults")?,
            total: value_u32_req(v, "total")?,
            start_at: value_u32_req(v, "startAt")?,
        })
    }
}

impl<'de> Deserialize<'de> for JiraComments {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

fn value_u32_req(v: &Value, key: &str) -> Result<u32> {
    crate::util::json_val::u64_opt(v, key)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| anyhow!("missing u32 field `{key}`"))
}

mod jira_iso8601_option {
    use anyhow::{Result, bail};
    use jiff::{ZonedDateTime, tz::TimeZone};
    use serde::Serializer;
    use serde_json::Value;

    pub fn serialize<S>(value: &Option<ZonedDateTime>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            None => serializer.serialize_none(),
            Some(dt) => {
                let year = dt.year();
                let sign = if year < 0 { '-' } else { '+' };
                let abs_year = year.unsigned_abs();
                let offset_secs = dt.offset().seconds();
                let tz = if offset_secs == 0 {
                    "Z".to_string()
                } else {
                    let tz_sign = if offset_secs < 0 { '-' } else { '+' };
                    let abs_secs = offset_secs.unsigned_abs();
                    format!("{tz_sign}{:02}:{:02}", abs_secs / 3600, (abs_secs % 3600) / 60)
                };
                serializer.serialize_str(&format!(
                    "{sign}{abs_year:06}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}{tz}",
                    dt.month(),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second(),
                    dt.subsec_nanosecond(),
                ))
            }
        }
    }

    pub fn parse_field(v: &Value, key: &str) -> Result<Option<ZonedDateTime>> {
        let raw = match v.get(key) {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(s)) => s.as_str(),
            Some(_) => bail!("invalid Jira timestamp field `{key}`"),
        };
        let normalized = if raw.starts_with("+00")
            && raw.len() > 7
            && raw.as_bytes()[3..7].iter().all(u8::is_ascii_digit)
        {
            &raw[3..]
        } else {
            raw
        };
        let (ts, offset) = crate::util::parse_rfc3339_with_offset(normalized)
            .ok_or_else(|| anyhow::anyhow!("invalid Jira timestamp: {raw}"))?;
        Ok(Some(ts.to_zoned_datetime(TimeZone::fixed(offset))))
    }
}

#[derive(Serialize, Debug)]
pub struct JiraComment {
    pub id: Option<String>,
    #[serde(rename = "self")]
    pub self_link: String,
    pub author: Option<JiraUser>,
    #[serde(rename = "updateAuthor")]
    pub update_author: Option<JiraUser>,
    #[serde(with = "jira_iso8601_option")]
    pub created: Option<jiff::ZonedDateTime>,
    #[serde(with = "jira_iso8601_option")]
    pub updated: Option<jiff::ZonedDateTime>,
    // Retain the raw string/ADF value; flatten_comment_bodies handles ADF using
    // the same extractor as issue descriptions, without an extra text cache.
    pub body: serde_json::Value,
    pub visibility: Option<JiraCommentVisibility>,
}

impl JiraComment {
    fn from_value(v: &Value) -> Result<Self> {
        let author = match v.get("author") {
            None | Some(Value::Null) => None,
            Some(u) => Some(JiraUser::from_value(u)?),
        };
        let update_author = match v.get("updateAuthor") {
            None | Some(Value::Null) => None,
            Some(u) => Some(JiraUser::from_value(u)?),
        };
        let visibility = match v.get("visibility") {
            None | Some(Value::Null) => None,
            Some(vis) => Some(JiraCommentVisibility::from_value(vis)?),
        };
        let body = v.get("body").cloned().ok_or_else(|| anyhow!("missing field `body`"))?;
        Ok(Self {
            id: crate::util::json_val::str_opt(v, "id"),
            self_link: crate::util::json_val::str_req(v, "self")?,
            author,
            update_author,
            created: jira_iso8601_option::parse_field(v, "created")?,
            updated: jira_iso8601_option::parse_field(v, "updated")?,
            body,
            visibility,
        })
    }
}

impl<'de> Deserialize<'de> for JiraComment {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Debug)]
pub struct JiraCommentVisibility {
    #[serde(rename = "type")]
    pub visibility_type: String,
    pub value: String,
}

impl JiraCommentVisibility {
    fn from_value(v: &Value) -> Result<Self> {
        Ok(Self {
            visibility_type: crate::util::json_val::str_req(v, "type")?,
            value: crate::util::json_val::str_req(v, "value")?,
        })
    }
}

impl<'de> Deserialize<'de> for JiraCommentVisibility {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct JiraUser {
    #[serde(rename = "accountId")]
    pub account_id: Option<String>,
    pub active: bool,
    #[serde(rename = "avatarUrls")]
    pub avatar_urls: Option<BTreeMap<String, String>>,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "emailAddress")]
    pub email_address: Option<String>,
    pub key: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "self")]
    pub self_link: String,
    #[serde(rename = "timeZone")]
    pub timezone: Option<String>,
}

impl JiraUser {
    fn from_value(v: &Value) -> Result<Self> {
        let avatar_urls = match v.get("avatarUrls") {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => {
                let mut out = BTreeMap::new();
                for (k, val) in map {
                    out.insert(
                        k.clone(),
                        val.as_str()
                            .ok_or_else(|| anyhow!("invalid `avatarUrls` entry"))?
                            .to_owned(),
                    );
                }
                Some(out)
            }
            Some(_) => bail!("invalid `avatarUrls`"),
        };
        Ok(Self {
            account_id: crate::util::json_val::str_opt(v, "accountId"),
            active: crate::util::json_val::bool_opt(v, "active")
                .ok_or_else(|| anyhow!("missing field `active`"))?,
            avatar_urls,
            display_name: crate::util::json_val::str_req(v, "displayName")?,
            email_address: crate::util::json_val::str_opt(v, "emailAddress"),
            key: crate::util::json_val::str_opt(v, "key"),
            name: crate::util::json_val::str_opt(v, "name"),
            self_link: crate::util::json_val::str_req(v, "self")?,
            timezone: crate::util::json_val::str_opt(v, "timeZone"),
        })
    }
}

impl<'de> Deserialize<'de> for JiraUser {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct JiraChangelog {
    #[serde(rename = "values")]
    pub histories: Vec<JiraHistory>,
}

impl JiraChangelog {
    fn from_value(v: &Value) -> Result<Self> {
        let arr = v
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing field `values`"))?;
        let mut histories = Vec::with_capacity(arr.len());
        for item in arr {
            histories.push(JiraHistory::from_value(item)?);
        }
        Ok(Self { histories })
    }
}

impl<'de> Deserialize<'de> for JiraChangelog {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct JiraHistory {
    /// Absent for anonymous or system edits (for example on Jira Server).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<JiraUser>,
    pub created: String,
    pub items: Vec<JiraHistoryItem>,
}

impl JiraHistory {
    fn from_value(v: &Value) -> Result<Self> {
        let author = match v.get("author") {
            None | Some(Value::Null) => None,
            Some(u) => Some(JiraUser::from_value(u)?),
        };
        let arr = v
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing field `items`"))?;
        let mut items = Vec::with_capacity(arr.len());
        for item in arr {
            items.push(JiraHistoryItem::from_value(item)?);
        }
        Ok(Self { author, created: crate::util::json_val::str_req(v, "created")?, items })
    }
}

impl<'de> Deserialize<'de> for JiraHistory {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct JiraHistoryItem {
    pub field: String,
    pub from: Option<String>,
    #[serde(rename = "fromString")]
    pub from_string: Option<String>,
    pub to: Option<String>,
    #[serde(rename = "toString")]
    pub to_string: Option<String>,
}

impl JiraHistoryItem {
    fn from_value(v: &Value) -> Result<Self> {
        Ok(Self {
            field: crate::util::json_val::str_req(v, "field")?,
            from: crate::util::json_val::str_opt(v, "from"),
            from_string: crate::util::json_val::str_opt(v, "fromString"),
            to: crate::util::json_val::str_opt(v, "to"),
            to_string: crate::util::json_val::str_opt(v, "toString"),
        })
    }
}

impl<'de> Deserialize<'de> for JiraHistoryItem {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

const JIRA_COMMENTS_PAGE_SIZE: u32 = 1000;
/// Jira Cloud caps changelog pages at 100 entries.
const JIRA_CHANGELOG_PAGE_SIZE: u64 = 100;
// Bound decoded bytes, not Content-Length: Jira responses may be compressed.
// This is per API page, not a total artifact/result limit.
const MAX_JIRA_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_JIRA_COMMENTS_PER_ISSUE: usize = 10_000;
const MAX_JIRA_COMMENTS_BYTES_PER_ISSUE: usize = 64 * 1024 * 1024;
const MAX_JIRA_CHANGELOG_HISTORIES_PER_ISSUE: usize = 10_000;
const MAX_JIRA_CHANGELOG_BYTES_PER_ISSUE: usize = 64 * 1024 * 1024;
const MAX_JIRA_PROJECT_PROPERTIES: usize = 1_000;
const MAX_JIRA_PROJECT_PROPERTIES_BYTES: usize = 64 * 1024 * 1024;
const MAX_JIRA_ATTACHMENTS_PER_ISSUE: usize = 100;
const MAX_JIRA_ATTACHMENTS_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_JIRA_OPTIONAL_EXPORT_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_JIRA_KEY_BYTES: usize = 128;

/// Field selector sent with every JQL search. Left unset, Jira Cloud returns
/// only `id`, `key`, `summary`, and `status`, silently dropping issue
/// descriptions from the scan.
const JIRA_SEARCH_FIELDS: &str = "*all";

/// Issues per search request; `--max-results` is a total, not a page size.
const JIRA_ISSUES_PAGE_SIZE: usize = 100;

/// Options for the original JQL download API. Keep exhaustive struct literals working.
#[derive(Clone, Copy, Debug, Default)]
pub struct DownloadIssueArtifactsOptions {
    pub include_comments: bool,
    pub include_changelog: bool,
}

/// Options for [`download_issues_to_dir_with_options`].
#[derive(Clone, Debug, Default)]
pub struct JiraFetchOptions {
    pub include_comments: bool,
    pub include_changelog: bool,
    /// Download the files attached to each issue so their content is scanned.
    pub include_attachments: bool,
    /// Export the properties apps store on each project, which can hold their configuration.
    pub include_project_properties: bool,
    /// Attachments larger than this many bytes are skipped.
    pub max_attachment_bytes: Option<u64>,
    /// Attachments whose extension is on its skip list are not downloaded.
    pub path_selection: crate::path_selection::PathSelection,
    /// Projects whose issues are read key by key (`KEY-1`, `KEY-2`, ...) instead of searched,
    /// for archived projects that a JQL search no longer returns.
    pub walk_projects: Vec<String>,
    /// Last issue number to read for `walk_projects`; without it the walk ends after a run of
    /// keys that do not exist.
    pub walk_max_number: Option<u64>,
}

/// Recursively extracts plain text from an Atlassian Document Format (ADF) node.
///
/// Jira Cloud API v3 returns issue descriptions as ADF — a nested JSON structure
/// rather than a plain string. This function walks the content tree and writes
/// leaf `"type": "text"` node values into a single output buffer so extraction
/// remains linear in the size of the final text.
fn extract_adf_text(node: &serde_json::Value) -> String {
    struct PendingSeparator<'a> {
        separator: &'a str,
        previous_ended_whitespace: bool,
    }

    struct TextAccumulator {
        text: String,
        last_char_is_whitespace: bool,
    }

    impl TextAccumulator {
        fn new() -> Self {
            Self { text: String::new(), last_char_is_whitespace: true }
        }

        fn len(&self) -> usize {
            self.text.len()
        }

        fn ends_with_newline(&self) -> bool {
            self.text.ends_with('\n')
        }

        fn last_char_is_whitespace(&self) -> bool {
            self.last_char_is_whitespace
        }

        fn write_text(
            &mut self,
            text: &str,
            pending_separator: &mut Option<PendingSeparator<'_>>,
        ) -> bool {
            if text.is_empty() {
                return false;
            }

            if let Some(pending_separator) = pending_separator.take() {
                let starts_non_whitespace =
                    text.chars().next().map(|ch| !ch.is_whitespace()).unwrap_or(false);
                if !pending_separator.previous_ended_whitespace && starts_non_whitespace {
                    self.text.push_str(pending_separator.separator);
                    if let Some(last_char) = pending_separator.separator.chars().last() {
                        self.last_char_is_whitespace = last_char.is_whitespace();
                    }
                }
            }

            self.text.push_str(text);
            if let Some(last_char) = text.chars().last() {
                self.last_char_is_whitespace = last_char.is_whitespace();
            }
            true
        }

        fn write_char(
            &mut self,
            ch: char,
            pending_separator: &mut Option<PendingSeparator<'_>>,
        ) -> bool {
            if let Some(pending_separator) = pending_separator.take()
                && !pending_separator.previous_ended_whitespace
                && !ch.is_whitespace()
            {
                self.text.push_str(pending_separator.separator);
                if let Some(last_char) = pending_separator.separator.chars().last() {
                    self.last_char_is_whitespace = last_char.is_whitespace();
                }
            }

            self.text.push(ch);
            self.last_char_is_whitespace = ch.is_whitespace();
            true
        }
    }

    fn write_adf_text(
        node: &serde_json::Value,
        output: &mut TextAccumulator,
        pending_separator: &mut Option<PendingSeparator<'_>>,
    ) -> bool {
        match node {
            serde_json::Value::Object(map) => {
                let node_type = map.get("type").and_then(|v| v.as_str());
                if node_type == Some("text") {
                    return output.write_text(
                        map.get("text").and_then(|v| v.as_str()).unwrap_or(""),
                        pending_separator,
                    );
                }
                if node_type == Some("hardBreak") {
                    return output.write_char('\n', pending_separator);
                }

                let start_len = output.len();
                if let Some(children) = map.get("content").and_then(|v| v.as_array()) {
                    let separator = match node_type {
                        Some("table") => Some("\n"),
                        Some("tableRow") => Some(" "),
                        _ => None,
                    };
                    let mut wrote_child_text = false;
                    let mut previous_ended_whitespace = true;
                    for child in children {
                        let mut child_pending_separator = if wrote_child_text {
                            separator.map(|separator| PendingSeparator {
                                separator,
                                previous_ended_whitespace,
                            })
                        } else {
                            pending_separator.take()
                        };
                        let child_wrote_text =
                            write_adf_text(child, output, &mut child_pending_separator);
                        if !wrote_child_text && !child_wrote_text {
                            *pending_separator = child_pending_separator;
                        }
                        if child_wrote_text {
                            wrote_child_text = true;
                            previous_ended_whitespace = output.last_char_is_whitespace();
                        }
                    }
                }

                if matches!(
                    node_type,
                    Some(
                        "paragraph"
                            | "heading"
                            | "blockquote"
                            | "listItem"
                            | "codeBlock"
                            | "tableRow"
                            | "table"
                    )
                ) && output.len() > start_len
                    && !output.ends_with_newline()
                {
                    output.text.push('\n');
                    output.last_char_is_whitespace = true;
                }

                output.len() > start_len
            }
            serde_json::Value::Array(arr) => {
                let start_len = output.len();
                let mut wrote_child_text = false;
                for child in arr {
                    let mut child_pending_separator =
                        if wrote_child_text { None } else { pending_separator.take() };
                    let child_wrote_text =
                        write_adf_text(child, output, &mut child_pending_separator);
                    if !wrote_child_text && !child_wrote_text {
                        *pending_separator = child_pending_separator;
                    }
                    if child_wrote_text {
                        wrote_child_text = true;
                    }
                }
                output.len() > start_len
            }
            _ => false,
        }
    }

    let mut output = TextAccumulator::new();
    let mut pending_separator = None;
    write_adf_text(node, &mut output, &mut pending_separator);
    output.text
}

/// Returns true if the value looks like an ADF document root.
fn is_adf(value: &serde_json::Value) -> bool {
    value.get("type").and_then(|v| v.as_str()).map(|t| t == "doc").unwrap_or(false)
}

/// An ADF document node: the root of a rich-text field's content.
fn is_adf_document(value: &serde_json::Value) -> bool {
    is_adf(value) && value.get("content").is_some_and(serde_json::Value::is_array)
}

/// Replaces every ADF document nested in `value` with its plain text.
fn flatten_adf_nodes(value: &mut serde_json::Value) {
    if is_adf_document(value) {
        let plain_text = extract_adf_text(value);
        *value = serde_json::Value::String(plain_text.trim_end_matches('\n').to_string());
        return;
    }
    match value {
        serde_json::Value::Object(map) => map.values_mut().for_each(flatten_adf_nodes),
        serde_json::Value::Array(items) => items.iter_mut().for_each(flatten_adf_nodes),
        _ => {}
    }
}

fn flatten_adf_fields(issue_value: &mut serde_json::Value) {
    // Jira Cloud API v3 returns rich-text fields (description, comments, environment, worklog
    // comments and custom fields) as Atlassian Document Format (ADF), a nested JSON tree
    // whose leaf text nodes contain the actual content, and formatting can split a secret
    // across several nodes. Flatten each document to a plain string so the rules can match.
    if let Some(fields) = issue_value.get_mut("fields") {
        flatten_adf_nodes(fields);
    }
}

/// Attributes that only place or number a node, which most documents carry on every paragraph.
const ADF_LAYOUT_ATTRIBUTES: [&str; 13] = [
    "localId",
    "order",
    "level",
    "layout",
    "width",
    "colspan",
    "rowspan",
    "colwidth",
    "language",
    "panelType",
    "isNumberColumnEnabled",
    "id",
    "collection",
];

/// Gathers the `attrs` of every node and mark of an ADF document, where link, card and
/// mention URLs live; flattening to plain text drops them.
fn collect_adf_attributes(node: &serde_json::Value, out: &mut Vec<serde_json::Value>) {
    match node {
        serde_json::Value::Object(map) => {
            if let Some(attrs) = map.get("attrs").and_then(|attrs| attrs.as_object()) {
                let mut kept = serde_json::Map::new();
                for (key, value) in attrs {
                    if !ADF_LAYOUT_ATTRIBUTES.contains(&key.as_str()) {
                        kept.insert(key.clone(), value.clone());
                    }
                }
                if !kept.is_empty() {
                    out.push(serde_json::json!({"type": map.get("type"), "attrs": kept}));
                }
            }
            for (key, child) in map {
                if key != "attrs" {
                    collect_adf_attributes(child, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            items.iter().for_each(|child| collect_adf_attributes(child, out));
        }
        _ => {}
    }
}

/// The attributes of every ADF document nested in `value`, keyed by where it sits.
fn collect_rich_text_attributes(
    value: &serde_json::Value,
    path: &str,
    out: &mut serde_json::Map<String, serde_json::Value>,
) {
    if is_adf_document(value) {
        let mut attributes = Vec::new();
        collect_adf_attributes(value, &mut attributes);
        if !attributes.is_empty() {
            out.insert(path.to_owned(), serde_json::Value::Array(attributes));
        }
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                collect_rich_text_attributes(child, &format!("{path}/{key}"), out);
            }
        }
        serde_json::Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                collect_rich_text_attributes(child, &format!("{path}/{index}"), out);
            }
        }
        _ => {}
    }
}

/// What flattening the rich-text fields of an issue leaves out of `issue.json`.
fn issue_rich_text_attributes(
    issue: &JiraIssue,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut attributes = serde_json::Map::new();
    let issue_value = serde_json::to_value(issue)?;
    if let Some(fields) = issue_value.get("fields") {
        collect_rich_text_attributes(fields, "/fields", &mut attributes);
    }
    Ok(attributes)
}

/// Flattens ADF comment bodies to plain text and returns the attributes they carried.
fn flatten_comment_bodies(
    comments: &mut [serde_json::Value],
) -> serde_json::Map<String, serde_json::Value> {
    let mut attributes = serde_json::Map::new();
    for (index, comment) in comments.iter_mut().enumerate() {
        if let Some(body) = comment.get("body").filter(|body| is_adf(body)) {
            let id = comment
                .get("id")
                .and_then(|id| id.as_str())
                .map_or_else(|| index.to_string(), str::to_owned);
            collect_rich_text_attributes(body, &format!("/comments/{id}/body"), &mut attributes);
        }
        let plain_text = comment
            .get("body")
            .and_then(|body| if is_adf(body) { Some(extract_adf_text(body)) } else { None });
        if let Some(plain_text) = plain_text
            && let Some(comment_obj) = comment.as_object_mut()
        {
            comment_obj.insert(
                "body".to_string(),
                serde_json::Value::String(plain_text.trim_end_matches('\n').to_string()),
            );
        }
    }
    attributes
}

fn http_client_builder(ignore_certs: bool) -> Result<http_client::ClientBuilder> {
    Ok(Client::builder()
        .redirect(http_client::redirect::Policy::none())
        .danger_accept_invalid_certs(ignore_certs))
}

fn build_http_client(ignore_certs: bool) -> Result<Client> {
    let mut builder = http_client_builder(ignore_certs)?;
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().no_timeouts {
        builder = builder.timeout(Duration::from_secs(30));
    }
    builder.build().context("Failed to build HTTP client")
}

/// Like `build_http_client`, but a file may take as long as it keeps arriving: the timeout
/// applies to each read, not to the whole download, which a large attachment would exceed.
fn build_download_client(ignore_certs: bool) -> Result<Client> {
    let mut builder = http_client_builder(ignore_certs)?;
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().no_timeouts {
        builder =
            builder.connect_timeout(Duration::from_secs(30)).read_timeout(Duration::from_secs(30));
    }
    builder.build().context("Failed to build HTTP client")
}

fn jira_response_body(mut response: http_client::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let unlimited_response = NetworkLimits::current().unlimited_response;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .map_err(http_client::Error::without_url)
        .context("Failed to read Jira response body")?
    {
        anyhow::ensure!(
            unlimited_response || body.len().saturating_add(chunk.len()) <= max_bytes,
            "Jira response exceeded the {max_bytes}-byte decoded body limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[inline(never)]
fn jira_json(response: http_client::Response) -> Result<Value> {
    let body = jira_response_body(response, MAX_JIRA_RESPONSE_BYTES)?;
    crate::util::json_val::parse_slice(&body).context("Invalid Jira JSON response")
}

/// Preserve explicit API roots and reverse-proxy context paths.
fn jira_api_url(jira_url: &Url, endpoint: &str) -> Result<Url> {
    anyhow::ensure!(
        jira_url.query().is_none() && jira_url.fragment().is_none(),
        "Jira --url must not contain query parameters or a fragment; pass the search expression with --jql"
    );
    let base = jira_url.as_str().trim_end_matches('/');
    let api = if base.contains("/rest/api/") {
        base.to_owned()
    } else if jira_url.host_str().is_some_and(|host| host.ends_with(".atlassian.net")) {
        format!("{base}/rest/api/3")
    } else {
        format!("{base}/rest/api/latest")
    };
    Url::parse(&format!("{api}/{endpoint}")).context("Invalid Jira API URL")
}

const JIRA_CONNECTION_ERROR: &str = "Cannot reach Jira API; check --url and network connectivity";

fn jira_checked(response: http_client::Response) -> Result<http_client::Response> {
    match response.status().as_u16() {
        200..=299 => Ok(response),
        401 | 403 => bail!(
            "Jira authentication or permission check failed (HTTP {}); check KF_JIRA_TOKEN and KF_JIRA_USER",
            response.status()
        ),
        429 => bail!("Jira rate limit persisted after 3 retries (HTTP 429)"),
        status => bail!("Jira API returned HTTP {status}; check --url and API permissions"),
    }
}

#[inline(never)]
fn jira_get_bytes(client: &Client, auth: &JiraAuth, url: Url) -> Result<Vec<u8>> {
    crate::util::AtlassianRetries::default().get(
        || auth.apply(client.get(url.clone())),
        JIRA_CONNECTION_ERROR,
        |response| jira_response_body(jira_checked(response)?, MAX_JIRA_RESPONSE_BYTES),
    )
}

#[inline(never)]
fn jira_get(
    client: &Client,
    auth: &JiraAuth,
    url: Url,
    parse_context: &'static str,
) -> Result<Value> {
    jira_get_with_len(client, auth, url, parse_context).map(|(value, _)| value)
}

#[inline(never)]
fn jira_get_with_len(
    client: &Client,
    auth: &JiraAuth,
    url: Url,
    parse_context: &'static str,
) -> Result<(Value, usize)> {
    let body = jira_get_bytes(client, auth, url)?;
    let len = body.len();
    let parsed = crate::util::json_val::parse_slice(&body)
        .context("Invalid Jira JSON response")
        .context(parse_context)?;
    Ok((parsed, len))
}

/// A key without a readable issue is an outcome rather than an error.
fn jira_get_issue(client: &Client, auth: &JiraAuth, url: Url) -> Result<KeyRead> {
    crate::util::AtlassianRetries::default().get(
        || auth.apply(client.get(url.clone())),
        JIRA_CONNECTION_ERROR,
        |response| match response.status().as_u16() {
            404 => Ok(KeyRead::Missing),
            403 => Ok(KeyRead::Forbidden),
            _ => {
                let raw = jira_json(jira_checked(response)?)?;
                JiraIssue::from_value(raw).context("Invalid Jira JSON response").map(KeyRead::Issue)
            }
        },
    )
}

/// The address people open the site at, for links shown in reports. Only the Atlassian API
/// gateway (`/ex/jira/<cloudId>`) needs it, because a browser cannot use that address; every
/// other `--url` returns `None` without a request, as does any failure.
pub fn browser_site_url(jira_url: &Url, ignore_certs: bool) -> Option<String> {
    if !jira_url.path().starts_with("/ex/jira/") {
        return None;
    }
    let fetched: Result<String> = (|| {
        let client = build_http_client(ignore_certs)?;
        let auth = JiraAuth::from_env()?;
        let url = jira_api_url(jira_url, "serverInfo")?;
        let raw = jira_get(&client, &auth, url, "Failed to parse Jira server information")?;
        crate::util::json_val::str_req(&raw, "baseUrl")
            .context("Failed to parse Jira server information")
    })();
    let base = match fetched {
        Ok(base_url) => Url::parse(&base_url).ok(),
        Err(error) => {
            log::debug!("Could not resolve the Jira site address for links: {error:#}");
            None
        }
    }?;
    let usable = matches!(base.scheme(), "http" | "https")
        && base.host_str().is_some()
        && base.query().is_none()
        && base.fragment().is_none();
    usable.then(|| base.as_str().trim_end_matches('/').to_owned())
}

/// Fail before acquiring issue artifacts when a URL or credentials are invalid.
pub fn check_access(jira_url: &Url, ignore_certs: bool) -> Result<()> {
    let auth = JiraAuth::from_env()?;
    let endpoint = if matches!(auth, JiraAuth::Anonymous) { "serverInfo" } else { "myself" };
    let body: serde_json::Value = jira_get(
        &build_http_client(ignore_certs)?,
        &auth,
        jira_api_url(jira_url, endpoint)?,
        "Jira access check returned invalid JSON; check --url",
    )?;
    anyhow::ensure!(
        body.is_object(),
        "Jira access check did not return an API object; check --url"
    );
    Ok(())
}

/// Add safe project exclusions to the same JQL search used for all discovery.
pub fn excluding_projects(jql: &str, projects: &[String]) -> Result<String> {
    if projects.is_empty() {
        return Ok(jql.to_owned());
    }
    let mut keys = Vec::new();
    for key in projects {
        anyhow::ensure!(
            !key.is_empty()
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
            "Invalid Jira project key for --skip-project"
        );
        keys.push(format!("\"{}\"", key.to_ascii_uppercase()));
    }
    // ORDER BY belongs after the predicate, not inside parenthesized JQL.
    let ordering = regex::Regex::new(r"(?i-u)\border\s+by\b").expect("constant JQL pattern");
    let mut candidates = ordering.find_iter(jql).peekable();
    let mut quote = None;
    let mut escaped = false;
    let mut split = jql.len();
    for (index, ch) in jql.char_indices() {
        if candidates.peek().is_some_and(|candidate| candidate.start() == index) {
            candidates.next();
            if quote.is_none() {
                split = index;
                break;
            }
        }
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        }
    }
    let predicate = jql[..split].trim();
    let predicate =
        if predicate.is_empty() { String::new() } else { format!("({predicate}) AND ") };
    Ok(format!("{predicate}project NOT IN ({}) {}", keys.join(", "), &jql[split..])
        .trim_end()
        .to_owned())
}

/// Jira authentication resolved from the environment. Cloud API tokens need
/// Basic auth with the account email; Bearer is for OAuth 2.0 tokens and
/// Server/Data Center PATs. Search and comment fetching both resolve auth here
/// so the two cannot drift apart.
#[derive(Clone, PartialEq, Eq)]
enum JiraAuth {
    Basic { user: String, token: String },
    Bearer(String),
    Anonymous,
}

// Hand-written so a token cannot reach logs or a failed assertion's output.
// The account email is kept: it is not a credential and is the useful part
// when diagnosing which identity was picked up.
impl std::fmt::Debug for JiraAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Basic { user, .. } => {
                f.debug_struct("Basic").field("user", user).field("token", &"<redacted>").finish()
            }
            Self::Bearer(_) => f.debug_tuple("Bearer").field(&"<redacted>").finish(),
            Self::Anonymous => f.write_str("Anonymous"),
        }
    }
}

impl JiraAuth {
    fn from_env() -> Result<Self> {
        match (std::env::var("KF_JIRA_USER").ok(), std::env::var("KF_JIRA_TOKEN").ok()) {
            (Some(user), Some(token)) => {
                if !user.contains('@') {
                    bail!("KF_JIRA_USER must be an email address");
                }
                Ok(Self::Basic { user, token })
            }
            (Some(_), None) => bail!(
                "KF_JIRA_USER is set but KF_JIRA_TOKEN is not; Jira Cloud Basic auth requires both"
            ),
            (None, Some(token)) => Ok(Self::Bearer(token)),
            (None, None) => Ok(Self::Anonymous),
        }
    }

    fn apply(&self, request: RequestBuilder) -> RequestBuilder {
        match self {
            Self::Basic { user, token } => request.basic_auth(user, Some(token)),
            Self::Bearer(token) => request.bearer_auth(token),
            Self::Anonymous => request,
        }
    }
}

/// Collects the strings under `value` that JSON would escape.
fn collect_escaped_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) if crate::util::json_escapes(text) => {
            out.push(text.clone());
        }
        serde_json::Value::Object(map) => {
            map.values().for_each(|child| collect_escaped_strings(child, out));
        }
        serde_json::Value::Array(items) => {
            items.iter().for_each(|child| collect_escaped_strings(child, out));
        }
        _ => {}
    }
}

/// Writes `texts` unescaped, so that rules for `"key": "value"` pairs and multi-line secrets
/// see what users typed rather than the JSON encoding of it (`\"key\": \"value\"`).
fn write_plain_text(file: PathBuf, texts: &[String], paths: &mut Vec<PathBuf>) -> Result<()> {
    if texts.is_empty() {
        return Ok(());
    }
    std::fs::write(&file, texts.join("\n\n") + "\n")?;
    paths.push(file);
    Ok(())
}

fn normalize_issue(issue: &JiraIssue) -> Result<serde_json::Value> {
    let mut issue_value = serde_json::to_value(issue)?;
    flatten_adf_fields(&mut issue_value);
    Ok(issue_value)
}

#[cfg(test)]
fn extract_embedded_comments(issue: &JiraIssue) -> Result<Option<(Vec<serde_json::Value>, bool)>> {
    Ok(raw_embedded_comments(issue)?.map(|(mut comments, is_complete)| {
        flatten_comment_bodies(&mut comments);
        (comments, is_complete)
    }))
}

/// The comments of the issue response with their bodies as returned, and whether they are all.
fn raw_embedded_comments(issue: &JiraIssue) -> Result<Option<(Vec<serde_json::Value>, bool)>> {
    let Some(comments) = issue.comments() else {
        return Ok(None);
    };

    let is_complete =
        comments.start_at.saturating_add(comments.comments.len() as u32) >= comments.total;
    let comments_json = comments
        .comments
        .into_iter()
        .map(serde_json::to_value)
        .collect::<serde_json::Result<Vec<_>>>()?;
    Ok(Some((comments_json, is_complete)))
}

fn issue_artifact_dir(output_dir: &Path, issue_key: &str) -> PathBuf {
    output_dir.join(issue_key)
}

/// Reads the pages of a JQL search one at a time, so a caller can write each page out before
/// asking for the next instead of holding every issue of a large project in memory.
struct SearchPager {
    client: Client,
    auth: JiraAuth,
    jira_url: Url,
    jql: String,
    cloud: bool,
    max_results: usize,
    unlimited: bool,
    seen_cursors: HashSet<String>,
    // Cloud paginates by cursor, Server/Data Center by offset.
    start_at: u64,
    next_page_token: Option<String>,
    received: u64,
    kept: usize,
    done: bool,
}

impl SearchPager {
    fn new(jira_url: &Url, jql: &str, max_results: usize, ignore_certs: bool) -> Result<Self> {
        Ok(Self {
            client: build_http_client(ignore_certs)?,
            auth: JiraAuth::from_env()?,
            jira_url: jira_url.clone(),
            jql: jql.to_owned(),
            cloud: jira_api_url(jira_url, "")?.path().trim_end_matches('/').ends_with("/3"),
            max_results,
            unlimited: NetworkLimits::current().unlimited_results,
            seen_cursors: HashSet::new(),
            start_at: 0,
            next_page_token: None,
            received: 0,
            kept: 0,
            done: false,
        })
    }

    /// The next page of issues, or `None` once the search is exhausted or `max_results` reached.
    /// Errors propagate: a rate limit partway through must not look like "no more issues".
    fn next_page(&mut self) -> Result<Option<Vec<JiraIssue>>> {
        if self.done || (!self.unlimited && self.kept >= self.max_results) {
            return Ok(None);
        }
        let page_size = if self.unlimited {
            JIRA_ISSUES_PAGE_SIZE
        } else {
            std::cmp::min(JIRA_ISSUES_PAGE_SIZE, self.max_results - self.kept)
        };
        let endpoint = if self.cloud { "search/jql" } else { "search" };
        let mut url = jira_api_url(&self.jira_url, endpoint)?;
        url.query_pairs_mut()
            .append_pair("jql", &self.jql)
            .append_pair("maxResults", &page_size.to_string())
            .append_pair("fields", JIRA_SEARCH_FIELDS);
        let used_cursor = self.next_page_token.is_some();
        if let Some(token) = &self.next_page_token {
            url.query_pairs_mut().append_pair("nextPageToken", token);
        } else if self.start_at > 0 {
            url.query_pairs_mut().append_pair("startAt", &self.start_at.to_string());
        }

        let mut raw =
            jira_get(&self.client, &self.auth, url, "Failed to parse Jira search response")?;
        let total = crate::util::json_val::u64_opt(&raw, "total");
        let is_last = crate::util::json_val::bool_opt(&raw, "isLast");
        let next_page_token = crate::util::json_val::str_opt(&raw, "nextPageToken")
            .or_else(|| crate::util::json_val::str_opt(&raw, "next_page_token"));
        let raw_issues = match raw.get_mut("issues").map(Value::take) {
            Some(Value::Array(arr)) => arr,
            _ => bail!("Failed to parse Jira search response: missing `issues`"),
        };
        let mut issues = Vec::with_capacity(raw_issues.len());
        for item in raw_issues {
            issues
                .push(JiraIssue::from_value(item).context("Failed to parse Jira search response")?);
        }
        let received = issues.len();
        self.received += received as u64;
        if !self.unlimited {
            issues.truncate(self.max_results - self.kept);
        }
        self.kept += issues.len();

        // An empty page keeps the loop bounded if the server keeps advertising more.
        if received == 0
            || is_last == Some(true)
            || total.is_some_and(|total| self.received >= total)
        {
            self.done = true;
        } else {
            match next_page_token {
                Some(token) => {
                    anyhow::ensure!(
                        self.seen_cursors.insert(token.clone()),
                        "Jira search repeated a pagination cursor"
                    );
                    self.next_page_token = Some(token);
                }
                // Reusing a spent cursor re-requests the same page forever, and an
                // offset means nothing to a cursor API.
                None if used_cursor || self.cloud => self.done = true,
                None => self.start_at += received as u64,
            }
        }
        Ok(Some(issues))
    }
}

pub fn fetch_issues(
    jira_url: &Url,
    jql: &str,
    max_results: usize,
    ignore_certs: bool,
) -> Result<Vec<JiraIssue>> {
    let mut pager = SearchPager::new(jira_url, jql, max_results, ignore_certs)?;
    let mut issues = Vec::new();
    while let Some(page) = pager.next_page()? {
        issues.extend(page);
    }
    Ok(issues)
}

/// Issues requested at the same time while walking the keys of a project.
const KEY_WALK_BATCH: u64 = 8;
/// Issues whose comments, changelog and attachments are fetched at the same time.
const ISSUE_CONCURRENCY: usize = 6;
/// Without a last number, a walk ends after this many keys in a row that do not exist.
const KEY_WALK_MAX_MISSES: u64 = 300;

/// Reads the issues of a project one batch at a time, as `PROJECT-1`, `PROJECT-2`, ... This
/// reaches an archived project, whose issues a JQL search no longer returns but whose keys still
/// resolve. An issue that was moved is returned by Jira under its new key and is left to its new
/// project. Keys that do not exist, or that the account cannot see, are skipped.
struct KeyWalker {
    client: Client,
    auth: JiraAuth,
    jira_url: Url,
    project: String,
    max_number: Option<u64>,
    max_issues: usize,
    unlimited: bool,
    next: u64,
    misses: u64,
    forbidden: u64,
    kept: usize,
    done: bool,
}

impl KeyWalker {
    fn new(
        jira_url: &Url,
        project: &str,
        max_number: Option<u64>,
        max_issues: usize,
        ignore_certs: bool,
    ) -> Result<Self> {
        anyhow::ensure!(
            is_path_safe_key(project) && !project.contains('-'),
            "Invalid Jira project key"
        );
        Ok(Self {
            client: build_http_client(ignore_certs)?,
            auth: JiraAuth::from_env()?,
            jira_url: jira_url.clone(),
            project: project.to_owned(),
            max_number,
            max_issues,
            unlimited: NetworkLimits::current().unlimited_results,
            next: 1,
            misses: 0,
            forbidden: 0,
            kept: 0,
            done: false,
        })
    }

    fn finish(&mut self) {
        if !self.done && self.forbidden > 0 {
            log::warn!(
                "{} issue(s) of Jira project {} answered HTTP 403 and were skipped; the account \
                 may lack permission on the project or on those issues",
                self.forbidden,
                self.project
            );
        }
        self.done = true;
    }

    /// The issues of the next batch of keys, or `None` when the walk is over.
    fn next_batch(&mut self) -> Result<Option<Vec<JiraIssue>>> {
        loop {
            if self.done {
                return Ok(None);
            }
            let end = match self.max_number {
                Some(max) if self.next > max => {
                    self.finish();
                    return Ok(None);
                }
                Some(max) => (self.next + KEY_WALK_BATCH).min(max + 1),
                None => self.next + KEY_WALK_BATCH,
            };
            let (client, auth, jira_url, project) =
                (&self.client, &self.auth, &self.jira_url, self.project.as_str());
            let mut batch: Vec<Result<KeyRead>> = Vec::with_capacity((end - self.next) as usize);
            limits::try_run_bounded_ordered_sync(
                self.next..end,
                KEY_WALK_BATCH as usize,
                |number| {
                    let url =
                        jira_api_url(jira_url, &format!("issue/{project}-{number}?fields=*all"))?;
                    jira_get_issue(client, auth, url)
                },
                |result| {
                    batch.push(result);
                    Ok::<(), anyhow::Error>(())
                },
            )?;
            let mut issues = Vec::new();
            for result in batch {
                match result? {
                    KeyRead::Issue(issue) => {
                        let own = issue
                            .key
                            .rsplit_once('-')
                            .is_some_and(|(key, _)| key.eq_ignore_ascii_case(&self.project));
                        if own {
                            self.misses = 0;
                            issues.push(issue);
                        } else {
                            // Count moved/non-owned issue responses toward the miss budget so a
                            // server returning other projects' keys cannot keep walking forever.
                            self.misses += 1;
                        }
                    }
                    KeyRead::Missing => self.misses += 1,
                    KeyRead::Forbidden => {
                        self.forbidden += 1;
                        self.misses += 1;
                    }
                }
            }
            self.next = end;
            if !self.unlimited {
                issues.truncate(self.max_issues - self.kept);
            }
            self.kept += issues.len();
            if (!self.unlimited && self.kept >= self.max_issues)
                || (self.max_number.is_none() && self.misses >= KEY_WALK_MAX_MISSES)
            {
                self.finish();
            }
            if issues.is_empty() {
                continue;
            }
            return Ok(Some(issues));
        }
    }
}

pub fn fetch_issues_by_key(
    jira_url: &Url,
    project: &str,
    max_number: Option<u64>,
    max_issues: usize,
    ignore_certs: bool,
) -> Result<Vec<JiraIssue>> {
    let mut walker = KeyWalker::new(jira_url, project, max_number, max_issues, ignore_certs)?;
    let mut issues = Vec::new();
    while let Some(batch) = walker.next_batch()? {
        issues.extend(batch);
    }
    Ok(issues)
}

/// What reading one key of a project walk found.
enum KeyRead {
    Issue(JiraIssue),
    Missing,
    Forbidden,
}

fn validate_issue_key(issue_key: &str) -> Result<()> {
    // Project keys may contain underscores. This guards path/URL syntax, not the
    // administrator-configurable project-key grammar or numeric-ID resolution.
    anyhow::ensure!(is_path_safe_key(issue_key), "Invalid Jira issue key");
    Ok(())
}

fn is_windows_reserved_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_path_safe_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_JIRA_KEY_BYTES
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !is_windows_reserved_name(key)
}

struct JiraExportBudget {
    optional_bytes: AtomicU64,
    attachment_bytes: AtomicU64,
    max_optional_bytes: u64,
    max_attachment_bytes: u64,
}

impl Default for JiraExportBudget {
    fn default() -> Self {
        Self {
            optional_bytes: AtomicU64::new(0),
            attachment_bytes: AtomicU64::new(0),
            max_optional_bytes: MAX_JIRA_OPTIONAL_EXPORT_TOTAL_BYTES,
            max_attachment_bytes: MAX_JIRA_ATTACHMENTS_TOTAL_BYTES,
        }
    }
}

impl JiraExportBudget {
    fn reserve_optional(&self, bytes: u64) -> Result<()> {
        if NetworkLimits::current().unlimited_response {
            return Ok(());
        }
        let prev = self.optional_bytes.fetch_add(bytes, Ordering::Relaxed);
        anyhow::ensure!(
            prev.saturating_add(bytes) <= self.max_optional_bytes,
            "Jira optional export exceeded the {}-byte scan budget",
            self.max_optional_bytes
        );
        Ok(())
    }

    fn remaining_attachment_bytes(&self) -> Option<u64> {
        if NetworkLimits::current().unlimited_response {
            return None;
        }
        let used = self.attachment_bytes.load(Ordering::Relaxed);
        Some(self.max_attachment_bytes.saturating_sub(used))
    }

    fn record_attachment_bytes(&self, bytes: u64) -> Result<()> {
        if NetworkLimits::current().unlimited_response {
            return Ok(());
        }
        let prev = self.attachment_bytes.fetch_add(bytes, Ordering::Relaxed);
        anyhow::ensure!(
            prev.saturating_add(bytes) <= self.max_attachment_bytes,
            "Jira attachment export exceeded the {}-byte scan budget",
            self.max_attachment_bytes
        );
        self.reserve_optional(bytes)
    }
}

pub fn fetch_comments(
    jira_url: &Url,
    issue_key: &str,
    ignore_certs: bool,
) -> Result<Vec<serde_json::Value>> {
    let mut comments = fetch_raw_comments(jira_url, issue_key, ignore_certs)?;
    flatten_comment_bodies(&mut comments);
    Ok(comments)
}

/// All comments of an issue with their bodies as the server returns them.
fn fetch_raw_comments(
    jira_url: &Url,
    issue_key: &str,
    ignore_certs: bool,
) -> Result<Vec<serde_json::Value>> {
    fetch_raw_comments_with_limits(
        jira_url,
        issue_key,
        ignore_certs,
        MAX_JIRA_COMMENTS_PER_ISSUE,
        MAX_JIRA_COMMENTS_BYTES_PER_ISSUE,
        None,
    )
}

fn fetch_raw_comments_with_limits(
    jira_url: &Url,
    issue_key: &str,
    ignore_certs: bool,
    max_comments: usize,
    max_bytes: usize,
    scan_budget: Option<&JiraExportBudget>,
) -> Result<Vec<serde_json::Value>> {
    validate_issue_key(issue_key)?;

    let client = build_http_client(ignore_certs)?;
    let auth = JiraAuth::from_env()?;
    let mut start_at = 0u32;
    let mut all_comments = Vec::new();
    let mut total_bytes = 0usize;
    let unlimited_results = NetworkLimits::current().unlimited_results;
    let unlimited_response = NetworkLimits::current().unlimited_response;

    loop {
        let url = jira_api_url(
            jira_url,
            &format!(
                "issue/{issue_key}/comment?startAt={start_at}&maxResults={JIRA_COMMENTS_PAGE_SIZE}"
            ),
        )?;
        let (mut raw_page, page_bytes) =
            jira_get_with_len(&client, &auth, url, "Failed to parse Jira comments JSON")?;
        let page_start_at =
            value_u32_req(&raw_page, "startAt").context("Failed to parse Jira comments JSON")?;
        let page_total =
            value_u32_req(&raw_page, "total").context("Failed to parse Jira comments JSON")?;
        let page_comments = match raw_page.get_mut("comments").map(Value::take) {
            Some(Value::Array(arr)) => arr,
            _ => bail!("Failed to parse Jira comments JSON: missing `comments`"),
        };
        total_bytes = total_bytes.saturating_add(page_bytes);
        anyhow::ensure!(
            unlimited_response || total_bytes <= max_bytes,
            "Jira comments for {issue_key} exceeded the {max_bytes}-byte aggregate limit"
        );
        if let Some(budget) = scan_budget {
            budget.reserve_optional(page_bytes as u64)?;
        }
        let received = page_comments.len() as u32;
        anyhow::ensure!(
            unlimited_results
                || all_comments.len().saturating_add(page_comments.len()) <= max_comments,
            "Jira comments for {issue_key} exceeded the {max_comments}-comment aggregate limit"
        );
        all_comments.extend(page_comments);

        if received == 0 || start_at.saturating_add(received) >= page_total {
            break;
        }

        let next = page_start_at.saturating_add(received);
        anyhow::ensure!(next > start_at, "Jira comments pagination did not advance");
        start_at = next;
    }

    Ok(all_comments)
}

pub fn fetch_changelog(
    jira_url: &Url,
    issue_key: &str,
    ignore_certs: bool,
) -> Result<JiraChangelog> {
    fetch_changelog_with_limits(
        jira_url,
        issue_key,
        ignore_certs,
        MAX_JIRA_CHANGELOG_HISTORIES_PER_ISSUE,
        MAX_JIRA_CHANGELOG_BYTES_PER_ISSUE,
        None,
    )
}

fn fetch_changelog_with_limits(
    jira_url: &Url,
    issue_key: &str,
    ignore_certs: bool,
    max_histories: usize,
    max_bytes: usize,
    scan_budget: Option<&JiraExportBudget>,
) -> Result<JiraChangelog> {
    validate_issue_key(issue_key)?;
    let client = build_http_client(ignore_certs)?;
    let auth = JiraAuth::from_env()?;
    let mut start_at = 0u64;
    let mut histories = Vec::new();
    let mut total_bytes = 0usize;
    let unlimited_results = NetworkLimits::current().unlimited_results;
    let unlimited_response = NetworkLimits::current().unlimited_response;
    loop {
        let url = jira_api_url(
            jira_url,
            &format!(
                "issue/{issue_key}/changelog?startAt={start_at}&maxResults={JIRA_CHANGELOG_PAGE_SIZE}"
            ),
        )?;
        let (raw_page, page_bytes) =
            jira_get_with_len(&client, &auth, url, "Failed to parse Jira changelog response")?;
        let raw_values = raw_page
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing field `values`"))
            .context("Failed to parse Jira changelog response")?;
        let mut page_values = Vec::with_capacity(raw_values.len());
        for item in raw_values {
            page_values.push(
                JiraHistory::from_value(item).context("Failed to parse Jira changelog response")?,
            );
        }
        let page_start_at = crate::util::json_val::u64_opt(&raw_page, "startAt");
        let page_total = crate::util::json_val::u64_opt(&raw_page, "total");
        let page_is_last = crate::util::json_val::bool_opt(&raw_page, "isLast");
        total_bytes = total_bytes.saturating_add(page_bytes);
        anyhow::ensure!(
            unlimited_response || total_bytes <= max_bytes,
            "Jira changelog for {issue_key} exceeded the {max_bytes}-byte aggregate limit"
        );
        if let Some(budget) = scan_budget {
            budget.reserve_optional(page_bytes as u64)?;
        }
        let received = page_values.len() as u64;
        anyhow::ensure!(
            unlimited_results || histories.len().saturating_add(page_values.len()) <= max_histories,
            "Jira changelog for {issue_key} exceeded the {max_histories}-history aggregate limit"
        );
        histories.extend(page_values);
        let page_start = page_start_at.unwrap_or(start_at);
        let next = page_start.saturating_add(received);
        // Stop on the last page or a response without pagination metadata (treated
        // as complete, as before). An empty page that claims more would silently
        // truncate the changelog, so it is an error like a non-advancing cursor.
        let more = match (page_is_last, page_total) {
            (Some(is_last), _) => !is_last,
            (None, Some(total)) => next < total,
            (None, None) => false,
        };
        if !more {
            break;
        }
        anyhow::ensure!(
            received > 0,
            "Jira changelog pagination returned an empty page before the last page"
        );
        anyhow::ensure!(next > start_at, "Jira changelog pagination did not advance");
        start_at = next;
    }
    Ok(JiraChangelog { histories })
}

/// Every property stored on a project, by key. Apps keep their configuration here, and some
/// store credentials in it.
pub fn fetch_project_properties(
    jira_url: &Url,
    project_key: &str,
    ignore_certs: bool,
) -> Result<BTreeMap<String, serde_json::Value>> {
    fetch_project_properties_with_limits(
        jira_url,
        project_key,
        ignore_certs,
        MAX_JIRA_PROJECT_PROPERTIES,
        MAX_JIRA_PROJECT_PROPERTIES_BYTES,
        None,
    )
}

fn fetch_project_properties_with_limits(
    jira_url: &Url,
    project_key: &str,
    ignore_certs: bool,
    max_properties: usize,
    max_bytes: usize,
    scan_budget: Option<&JiraExportBudget>,
) -> Result<BTreeMap<String, serde_json::Value>> {
    anyhow::ensure!(is_path_safe_key(project_key), "Invalid Jira project key");
    let client = build_http_client(ignore_certs)?;
    let auth = JiraAuth::from_env()?;
    let list_url = jira_api_url(jira_url, &format!("project/{project_key}/properties"))?;
    let (raw_listed, list_bytes) = jira_get_with_len(
        &client,
        &auth,
        list_url.clone(),
        "Failed to parse Jira project properties response",
    )?;
    let mut keys = Vec::new();
    for item in crate::util::json_val::arr(&raw_listed, "keys") {
        keys.push(
            crate::util::json_val::str_req(item, "key")
                .context("Failed to parse Jira project properties response")?,
        );
    }
    let unlimited_results = NetworkLimits::current().unlimited_results;
    let unlimited_response = NetworkLimits::current().unlimited_response;
    anyhow::ensure!(
        unlimited_results || keys.len() <= max_properties,
        "Jira project {project_key} properties exceeded the {max_properties}-property aggregate limit"
    );
    let mut total_bytes = list_bytes;
    anyhow::ensure!(
        unlimited_response || total_bytes <= max_bytes,
        "Jira project {project_key} properties exceeded the {max_bytes}-byte aggregate limit"
    );
    if let Some(budget) = scan_budget {
        budget.reserve_optional(list_bytes as u64)?;
    }

    let (client, auth, list_url) = (&client, &auth, &list_url);
    let mut properties = BTreeMap::new();
    limits::try_run_bounded_ordered_sync(
        keys.into_iter(),
        4,
        |key| {
            // `push` percent-encodes the key, which may hold characters such as `:` or `*`.
            let mut url = list_url.clone();
            url.path_segments_mut()
                .map_err(|_| anyhow::anyhow!("Jira URL cannot be used as an API base"))?
                .push(&key);
            let (mut raw_prop, prop_bytes) =
                jira_get_with_len(client, auth, url, "Failed to parse a Jira project property")?;
            let value = raw_prop.get_mut("value").map(Value::take).unwrap_or(Value::Null);
            anyhow::Ok((key, value, prop_bytes))
        },
        |property| {
            let (key, value, prop_bytes) = property?;
            total_bytes = total_bytes.saturating_add(prop_bytes);
            anyhow::ensure!(
                unlimited_response || total_bytes <= max_bytes,
                "Jira project {project_key} properties exceeded the {max_bytes}-byte aggregate limit"
            );
            if let Some(budget) = scan_budget {
                budget.reserve_optional(prop_bytes as u64)?;
            }
            properties.insert(key, value);
            Ok(())
        },
    )?;
    Ok(properties)
}

/// An entry of an issue's `attachment` field.
struct JiraAttachment {
    id: serde_json::Value,
    filename: String,
    size: Option<u64>,
    content: Option<String>,
}

impl JiraAttachment {
    fn from_value(value: &serde_json::Value) -> Option<Self> {
        let obj = value.as_object()?;
        let id = obj.get("id")?.clone();
        let filename = obj.get("filename")?.as_str()?.to_owned();
        let size = match obj.get("size") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_u64()?),
        };
        let content = match obj.get("content") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_str()?.to_owned()),
        };
        Some(Self { id, filename, size, content })
    }

    /// Jira ids are numeric, as a string or a number depending on the endpoint.
    fn id(&self) -> Option<String> {
        let id = match &self.id {
            serde_json::Value::String(id) => id.clone(),
            serde_json::Value::Number(id) => id.to_string(),
            _ => return None,
        };
        (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())).then_some(id)
    }
}

/// Longest attachment name kept in a file name, in bytes; long ones keep their start and end.
const MAX_ATTACHMENT_NAME_BYTES: usize = 100;

fn attachment_file_name(id: &str, filename: &str) -> String {
    let cleaned: String = filename
        .chars()
        .map(|ch| match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            // Zero-width and text-direction marks can disguise a file's real name.
            '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}' => '_',
            c => c,
        })
        .collect();
    let cleaned = crate::util::trim_file_name_edges(&cleaned);
    let name = if cleaned.is_empty() {
        "attachment".to_string()
    } else {
        crate::util::shorten_file_name(cleaned, MAX_ATTACHMENT_NAME_BYTES)
    };
    format!("{id}-{name}")
}

/// Downloads one attachment to `dest`. Returns false when it exceeds `limit`.
fn download_attachment_with_retry(
    client: &Client,
    auth: &JiraAuth,
    url: &Url,
    dest: &Path,
    limit: Option<u64>,
) -> Result<bool> {
    // Without this Jira Cloud answers with a redirect to its media service.
    let mut url = url.clone();
    url.query_pairs_mut().append_pair("redirect", "false");
    crate::util::AtlassianRetries::default().get(
        || auth.apply(client.get(url.clone())),
        JIRA_CONNECTION_ERROR,
        |response| crate::util::save_atlassian_attachment(jira_checked(response)?, dest, limit),
    )
}

/// Downloads the files attached to an issue into `<issue dir>/attachments`.
#[allow(clippy::too_many_arguments)]
fn download_issue_attachments(
    client: &Client,
    auth: &JiraAuth,
    jira_url: &Url,
    issue: &JiraIssue,
    issue_dir: &Path,
    selection: &crate::path_selection::PathSelection,
    limit: Option<u64>,
    budget: &JiraExportBudget,
) -> Result<Vec<PathBuf>> {
    let mut saved = Vec::new();
    let Some(entries) = issue.fields.get("attachment").and_then(|value| value.as_array()) else {
        return Ok(saved);
    };
    let unlimited_results = NetworkLimits::current().unlimited_results;
    let dir = issue_dir.join("attachments");
    for entry in entries {
        if !unlimited_results && saved.len() >= MAX_JIRA_ATTACHMENTS_PER_ISSUE {
            log::warn!(
                "Stopping Jira attachment downloads for {}: reached per-issue limit ({})",
                issue.key,
                MAX_JIRA_ATTACHMENTS_PER_ISSUE
            );
            break;
        }
        let Some(attachment) = JiraAttachment::from_value(entry) else {
            continue;
        };
        let Some(id) = attachment.id() else {
            log::debug!("Jira attachment has no numeric id issue={}", issue.key.as_str());
            continue;
        };
        if selection.skips_file_name(&attachment.filename) {
            log::debug!(
                "Not downloading Jira attachment {:?} ({id}): its extension is skipped issue={}",
                attachment.filename,
                issue.key.as_str()
            );
            continue;
        }
        let remaining_budget = budget.remaining_attachment_bytes();
        let effective_limit = match (limit, remaining_budget) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if remaining_budget == Some(0) {
            bail!(
                "Jira attachment export exceeded the {}-byte scan budget",
                budget.max_attachment_bytes
            );
        }
        if let (Some(limit), Some(size)) = (limit, attachment.size)
            && size > limit
        {
            log::warn!(
                "Skipping Jira attachment {:?} ({id}) of {}: {} exceeds --max-file-size ({})",
                attachment.filename,
                issue.key,
                mib(size),
                mib(limit)
            );
            continue;
        }
        if let (Some(remaining), Some(size)) = (remaining_budget, attachment.size)
            && size > remaining
        {
            bail!(
                "Jira attachment {:?} ({id}) of {} ({} bytes) exceeds remaining scan attachment budget ({} bytes)",
                attachment.filename,
                issue.key,
                size,
                remaining
            );
        }
        // `content` is the download URL, on the same host as the API; anything else is ignored.
        let url = match attachment
            .content
            .as_deref()
            .and_then(|content| Url::parse(content).ok())
            .filter(|content| content.origin() == jira_url.origin())
        {
            Some(url) => url,
            None => jira_api_url(jira_url, &format!("attachment/content/{id}"))?,
        };
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(attachment_file_name(&id, &attachment.filename));
        let complete =
            match download_attachment_with_retry(client, auth, &url, &dest, effective_limit) {
                Ok(complete) => complete,
                Err(error) => {
                    // One unreadable attachment, such as a restricted one, must not end the scan.
                    let _ = std::fs::remove_file(&dest);
                    log::warn!(
                        "Skipping Jira attachment {:?} ({id}) of {}: {error:#}",
                        attachment.filename,
                        issue.key
                    );
                    continue;
                }
            };
        if complete {
            let written = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
            if let Err(err) = budget.record_attachment_bytes(written) {
                let _ = std::fs::remove_file(&dest);
                return Err(err);
            }
            saved.push(dest);
        } else if remaining_budget.is_some_and(|rem| limit.is_none_or(|l| rem < l)) {
            bail!(
                "Jira attachment export exceeded the {}-byte scan budget",
                budget.max_attachment_bytes
            );
        } else {
            log::warn!(
                "Skipping Jira attachment {:?} ({id}) of {}: its download exceeds \
                 --max-file-size",
                attachment.filename,
                issue.key
            );
        }
    }
    Ok(saved)
}

/// Sizes in warnings, in the unit people compare against `--max-file-size`.
fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Download issues matching a JQL query, including any requested comments and history.
#[allow(clippy::ptr_arg)] // Preserve the original function signature.
pub fn download_issues_to_dir(
    jira_url: &Url,
    jql: &str,
    max_results: usize,
    ignore_certs: bool,
    output_dir: &PathBuf,
    options: DownloadIssueArtifactsOptions,
) -> Result<Vec<PathBuf>> {
    download_issues_to_dir_with_options(
        jira_url,
        Some(jql),
        max_results,
        ignore_certs,
        output_dir,
        JiraFetchOptions {
            include_comments: options.include_comments,
            include_changelog: options.include_changelog,
            ..Default::default()
        },
    )
}

/// Download issues by JQL, project walk, or both. An empty JQL string remains a search.
pub fn download_issues_to_dir_with_options(
    jira_url: &Url,
    jql: Option<&str>,
    max_results: usize,
    ignore_certs: bool,
    output_dir: &Path,
    options: JiraFetchOptions,
) -> Result<Vec<PathBuf>> {
    check_access(jira_url, ignore_certs)?;
    std::fs::create_dir_all(output_dir)?;
    let attachment_http = if options.include_attachments {
        Some((build_download_client(ignore_certs)?, JiraAuth::from_env()?))
    } else {
        None
    };
    let budget = JiraExportBudget::default();
    let sink = IssueSink {
        jira_url,
        ignore_certs,
        output_dir,
        options: &options,
        attachment_http: attachment_http.as_ref(),
        budget: &budget,
    };
    let mut paths = Vec::new();
    let mut projects = std::collections::BTreeSet::new();
    let mut seen = HashSet::new();
    // Each page of issues is written out before the next is requested, so a large project is
    // never held in memory and its files appear while the search is still running.
    // An empty query is still a search (Server and Data Center return every visible issue).
    if let Some(jql) = jql {
        let mut pager = SearchPager::new(jira_url, jql, max_results, ignore_certs)?;
        let mut page = pager.next_page()?;
        while let Some(current) = page {
            let fresh: Vec<JiraIssue> =
                current.into_iter().filter(|issue| seen.insert(issue.key.clone())).collect();
            // The next page is requested while this one is written.
            let (next, written) = limits::join2_sync(
                || pager.next_page(),
                || sink.write_all(fresh, &mut paths, &mut projects),
            );
            written?;
            page = next?;
        }
    }
    for project in &options.walk_projects {
        let mut walker =
            KeyWalker::new(jira_url, project, options.walk_max_number, max_results, ignore_certs)?;
        let mut batch = walker.next_batch()?;
        while let Some(current) = batch {
            let fresh: Vec<JiraIssue> =
                current.into_iter().filter(|issue| seen.insert(issue.key.clone())).collect();
            let (next, written) = limits::join2_sync(
                || walker.next_batch(),
                || sink.write_all(fresh, &mut paths, &mut projects),
            );
            written?;
            batch = next?;
        }
    }

    for project in projects {
        match fetch_project_properties_with_limits(
            jira_url,
            &project,
            ignore_certs,
            MAX_JIRA_PROJECT_PROPERTIES,
            MAX_JIRA_PROJECT_PROPERTIES_BYTES,
            Some(&budget),
        ) {
            Ok(properties) if !properties.is_empty() => {
                // The first path segment is the project, so findings link to `/browse/<project>`.
                let dir = issue_artifact_dir(output_dir, &project);
                let file = dir.join("project-properties.json");
                let properties_value = serde_json::to_value(&properties)?;
                let bytes = serde_json::to_vec(&properties_value)?;
                // A key the file system cannot name (such as CON on Windows) must not end the scan.
                match std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&file, bytes)) {
                    Ok(()) => {
                        paths.push(file);
                        let mut texts = Vec::new();
                        collect_escaped_strings(&properties_value, &mut texts);
                        let text_file = dir.join("project-properties.txt");
                        if let Err(error) = write_plain_text(text_file, &texts, &mut paths) {
                            log::warn!(
                                "Skipping the plain-text properties of Jira project {project}: \
                                 {error:#}"
                            );
                        }
                    }
                    Err(error) => log::warn!(
                        "Skipping the properties of Jira project {project}: cannot write {}: \
                         {error}",
                        file.display()
                    ),
                }
            }
            Ok(_) => {}
            Err(error) => {
                log::warn!("Skipping the properties of Jira project {project}: {error:#}");
            }
        }
    }
    Ok(paths)
}

/// Where and how the artifacts of one issue are written.
struct IssueSink<'a> {
    jira_url: &'a Url,
    ignore_certs: bool,
    output_dir: &'a Path,
    options: &'a JiraFetchOptions,
    attachment_http: Option<&'a (Client, JiraAuth)>,
    budget: &'a JiraExportBudget,
}

impl IssueSink<'_> {
    /// Writes a page of issues, several at a time: each one needs its own requests for
    /// comments, changelog and attachments, which would otherwise run one after the other.
    fn write_all(
        &self,
        issues: Vec<JiraIssue>,
        paths: &mut Vec<PathBuf>,
        projects: &mut std::collections::BTreeSet<String>,
    ) -> Result<()> {
        limits::try_run_bounded_ordered_sync(
            issues.into_iter(),
            ISSUE_CONCURRENCY,
            |issue| self.write(issue),
            |result| {
                let (issue_paths, issue_projects) = result?;
                paths.extend(issue_paths);
                projects.extend(issue_projects);
                Ok(())
            },
        )
    }

    fn write(
        &self,
        issue: JiraIssue,
    ) -> Result<(Vec<PathBuf>, std::collections::BTreeSet<String>)> {
        let mut paths = Vec::new();
        let mut projects = std::collections::BTreeSet::new();
        let IssueSink { jira_url, ignore_certs, output_dir, options, attachment_http, budget } =
            *self;
        if let Err(error) = validate_issue_key(&issue.key) {
            log::warn!("Skipping Jira issue with unsafe key {:?}: {error}", issue.key);
            return Ok((paths, projects));
        }
        if options.include_project_properties {
            let project = issue
                .fields
                .get("project")
                .and_then(|project| project.get("key"))
                .and_then(|key| key.as_str())
                .or_else(|| issue.key.rsplit_once('-').map(|(project, _)| project));
            projects.extend(project.map(str::to_owned));
        }
        let issue_dir = issue_artifact_dir(output_dir, &issue.key);
        if let Err(error) = std::fs::create_dir_all(&issue_dir) {
            log::warn!(
                "Skipping Jira issue {}: cannot create {}: {error}",
                issue.key,
                issue_dir.display()
            );
            return Ok((paths, projects));
        }

        let issue_value = normalize_issue(&issue)?;
        let file = issue_dir.join("issue.json");
        if let Err(error) = std::fs::write(&file, serde_json::to_vec(&issue_value)?) {
            log::warn!(
                "Skipping Jira issue {}: cannot write {}: {error}",
                issue.key,
                file.display()
            );
            return Ok((paths, projects));
        }
        paths.push(file);

        // With --include-comments the comments artifact covers the embedded comments.
        let mut texts = Vec::new();
        if let Some(fields) = issue_value.get("fields").and_then(|fields| fields.as_object()) {
            for (_, value) in fields
                .iter()
                .filter(|(key, _)| !(options.include_comments && key.as_str() == "comment"))
            {
                collect_escaped_strings(value, &mut texts);
            }
        }
        write_plain_text(issue_dir.join("issue.txt"), &texts, &mut paths)?;

        let mut rich_text = issue_rich_text_attributes(&issue)?;
        if options.include_comments {
            let (mut comments, fetched) = match raw_embedded_comments(&issue)? {
                Some((comments, true)) => (comments, false),
                Some((_, false)) | None => (
                    fetch_raw_comments_with_limits(
                        jira_url,
                        &issue.key,
                        ignore_certs,
                        MAX_JIRA_COMMENTS_PER_ISSUE,
                        MAX_JIRA_COMMENTS_BYTES_PER_ISSUE,
                        Some(budget),
                    )?,
                    true,
                ),
            };
            rich_text.extend(flatten_comment_bodies(&mut comments));
            let file = issue_dir.join("comments.json");
            std::fs::write(&file, serde_json::to_vec(&comments)?)?;
            paths.push(file);

            // The typed embedded comments omit app-specific properties. Keep the
            // original fields (with ADF flattened) even if a separate page was fetched.
            let mut texts = Vec::new();
            if let Some(embedded) = issue_value.pointer("/fields/comment") {
                collect_escaped_strings(embedded, &mut texts);
            }
            if fetched {
                let mut extra = Vec::new();
                for comment in &comments {
                    collect_escaped_strings(comment, &mut extra);
                }
                // A fetched page can overlap the embedded preview.
                let embedded: HashSet<_> = texts.iter().collect();
                extra.retain(|text| !embedded.contains(text));
                texts.extend(extra);
            }
            write_plain_text(issue_dir.join("comments.txt"), &texts, &mut paths)?;
        }

        // Flattening to text drops the URLs of links and cards; keep them scannable.
        if !rich_text.is_empty() {
            let file = issue_dir.join("rich-text-attributes.json");
            std::fs::write(&file, serde_json::to_vec(&rich_text)?)?;
            paths.push(file);
        }

        if options.include_changelog {
            let changelog = fetch_changelog_with_limits(
                jira_url,
                &issue.key,
                ignore_certs,
                MAX_JIRA_CHANGELOG_HISTORIES_PER_ISSUE,
                MAX_JIRA_CHANGELOG_BYTES_PER_ISSUE,
                Some(budget),
            )?;
            let changelog_value = serde_json::to_value(&changelog)?;
            let file = issue_dir.join("changelog.json");
            std::fs::write(&file, serde_json::to_vec(&changelog_value)?)?;
            paths.push(file);

            // The old and new text of a description or comment edit is free text.
            let mut texts = Vec::new();
            collect_escaped_strings(&changelog_value, &mut texts);
            write_plain_text(issue_dir.join("changelog.txt"), &texts, &mut paths)?;
        }

        if let Some((client, auth)) = &attachment_http {
            paths.extend(download_issue_attachments(
                client,
                auth,
                jira_url,
                &issue,
                &issue_dir,
                &options.path_selection,
                options.max_attachment_bytes,
                budget,
            )?);
        }
        Ok((paths, projects))
    }
}

#[cfg(test)]
mod tests {
    fn compatibility_issue() -> serde_json::Value {
        json!({
            "self": "https://jira.example.com/rest/api/3/issue/COMPAT-1",
            "key": "COMPAT-1",
            "id": "123",
            "fields": {
                "summary": "summary-secret",
                "customfield_123": {
                    "nested": ["custom-secret", 42, true, null, {"unicode": "秘密"}]
                },
                "environment": {"custom": "environment-secret"},
                "description": {
                    "type": "doc", "version": 1,
                    "content": [{"type": "paragraph", "content": [
                        {"type": "text", "text": "description-"},
                        {"type": "text", "text": "secret"}
                    ]}]
                },
                "comment": {
                    "self": "https://jira.example.com/rest/api/3/issue/COMPAT-1/comment",
                    "startAt": 0, "maxResults": 1, "total": 1,
                    "custom_wrapper": "wrapper-secret",
                    "comments": [{
                        "self": "https://jira.example.com/rest/api/3/issue/COMPAT-1/comment/1",
                        "id": "1",
                        "custom_comment": {"nested": ["comment-custom-secret"]},
                        "body": {
                            "type": "doc", "version": 1,
                            "content": [{"type": "paragraph", "content": [
                                {"type": "text", "text": "comment-secret"}
                            ]}]
                        },
                        "created": "2026-10-18T12:34:56.123+0530",
                        "updated": "2026-10-19T01:02:03Z",
                        "visibility": {"type": "role", "value": "Administrators"}
                    }]
                }
            }
        })
    }

    #[test]
    fn issue_response_compatibility_preserves_raw_fields_and_normalized_artifacts() {
        let original = compatibility_issue();
        let issue: super::JiraIssue = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(issue.self_link, original["self"].as_str().unwrap());
        assert_eq!(issue.key, "COMPAT-1");
        assert_eq!(issue.id, "123");
        assert_eq!(issue.fields["customfield_123"], original["fields"]["customfield_123"]);
        assert_eq!(serde_json::to_value(issue.clone()).unwrap(), original);
        assert!(issue.field::<String>("missing").is_none());
        assert!(issue.field::<String>("customfield_123").unwrap().is_err());
        assert_eq!(issue.field::<String>("summary").unwrap().unwrap(), "summary-secret");

        let mut expected = original.clone();
        expected["fields"]["description"] = json!("description-secret");
        expected["fields"]["comment"]["comments"][0]["body"] = json!("comment-secret");
        assert_eq!(super::normalize_issue(&issue).unwrap(), expected);
        // Normalizing the scanned artifact must not mutate the response used for
        // embedded-comment completeness checks or discard arbitrary secret text.
        assert_eq!(serde_json::to_value(&issue).unwrap(), original);
    }

    #[test]
    fn embedded_comment_response_compatibility_keeps_defaults_dates_and_visibility() {
        let issue: super::JiraIssue = serde_json::from_value(compatibility_issue()).unwrap();
        let page = issue.comments().unwrap();
        assert_eq!(page.self_link, "https://jira.example.com/rest/api/3/issue/COMPAT-1/comment");
        assert_eq!((page.start_at, page.max_results, page.total), (0, 1, 1));
        let (comments, complete) = extract_embedded_comments(&issue).unwrap().unwrap();
        assert!(complete);
        // Freeze the previous typed embedded-comment serialization. The raw
        // custom properties are retained separately in the issue artifact.
        assert_eq!(
            comments,
            vec![json!({
                "self": "https://jira.example.com/rest/api/3/issue/COMPAT-1/comment/1",
                "id": "1", "author": null, "updateAuthor": null,
                "created": "+002026-10-18T12:34:56.123000000+05:30",
                "updated": "+002026-10-19T01:02:03.000000000Z",
                "body": "comment-secret",
                "visibility": {"type": "role", "value": "Administrators"}
            })]
        );
    }

    #[test]
    fn embedded_comment_response_compatibility_rejects_invalid_wrappers() {
        for pointer in [
            "/fields/comment/self",
            "/fields/comment/startAt",
            "/fields/comment/maxResults",
            "/fields/comment/total",
            "/fields/comment/comments/0/self",
        ] {
            let mut value = compatibility_issue();
            *value.pointer_mut(pointer).unwrap() = json!(null);
            let issue: super::JiraIssue = serde_json::from_value(value).unwrap();
            assert!(issue.comments().is_none(), "invalid embedded page at {pointer}");
            assert!(extract_embedded_comments(&issue).unwrap().is_none());
        }
        for (field, value) in [
            ("created", json!("not-a-timestamp")),
            ("updated", json!(42)),
            ("author", json!({"displayName": "incomplete user"})),
        ] {
            let mut value_json = compatibility_issue();
            value_json["fields"]["comment"]["comments"][0][field] = value;
            let issue: super::JiraIssue = serde_json::from_value(value_json).unwrap();
            assert!(issue.comments().is_none(), "invalid embedded comment {field}");
        }
    }

    #[tokio::test]
    async fn changelog_response_compatibility_preserves_known_fields_and_optional_nulls() {
        let server = MockServer::start().await;
        let author = json!({
            "accountId": "account-secret", "active": false,
            "avatarUrls": {"48x48": "https://jira.example.com/avatar?secret=avatar-secret"},
            "displayName": "display-secret", "emailAddress": "user@example.com",
            "key": "key-secret", "name": "name-secret",
            "self": "https://jira.example.com/user/1", "timeZone": "Europe/London"
        });
        let body = json!({"values": [{
            "author": author.clone(), "created": "unparsed-created-secret",
            "items": [
                {"field": "customfield_123", "from": "from-secret", "fromString": "before-secret",
                 "to": "to-secret", "toString": "after-secret"},
                {"field": "description"}
            ]
        }]});
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/COMPAT-1/changelog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let changelog = without_jira_credentials(|| {
            super::fetch_changelog(&Url::parse(&server.uri()).unwrap(), "COMPAT-1", false)
        })
        .unwrap();
        assert_eq!(changelog.histories.len(), 1);
        assert_eq!(changelog.histories[0].items[0].from_string.as_deref(), Some("before-secret"));
        assert_eq!(
            serde_json::to_value(changelog).unwrap(),
            json!({"values": [{
                "author": author, "created": "unparsed-created-secret",
                "items": [
                    {"field": "customfield_123", "from": "from-secret", "fromString": "before-secret",
                     "to": "to-secret", "toString": "after-secret"},
                    {"field": "description", "from": null, "fromString": null, "to": null, "toString": null}
                ]
            }]})
        );
    }

    #[tokio::test]
    async fn complete_embedded_comments_avoid_fetching_and_keep_raw_issue_fields() {
        let server = MockServer::start().await;
        let mut issue = compatibility_issue();
        // A complete page with missing optional comment fields must serialize
        // those fields as null rather than silently omitting them.
        issue["fields"]["comment"]["comments"][0] = json!({
            "self": "https://jira.example.com/comment/1", "body": "plain-secret"
        });
        for (endpoint, body) in
            [("serverInfo", json!({})), ("search", json!({"issues": [issue.clone()], "total": 1}))]
        {
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/latest/{endpoint}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = without_jira_credentials(|| {
            super::download_issues_to_dir(
                &Url::parse(&server.uri()).unwrap(),
                "project = COMPAT",
                1,
                false,
                &dir.path().to_path_buf(),
                super::DownloadIssueArtifactsOptions {
                    include_comments: true,
                    include_changelog: false,
                },
            )
        })
        .unwrap();
        assert_eq!(paths.len(), 2);
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        let read = |name| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(dir.path().join("COMPAT-1").join(name)).unwrap())
                .unwrap()
        };
        issue["fields"]["description"] = json!("description-secret");
        assert_eq!(read("issue.json"), issue);
        assert_eq!(
            read("comments.json"),
            json!([{
                "self": "https://jira.example.com/comment/1", "body": "plain-secret",
                "id": null, "author": null, "updateAuthor": null, "created": null,
                "updated": null, "visibility": null
            }])
        );
    }

    #[tokio::test]
    async fn partial_embedded_comments_fetch_complete_raw_comments_and_convert_adf() {
        let server = MockServer::start().await;
        let mut issue = compatibility_issue();
        issue["fields"]["comment"]["total"] = json!(2);
        let preview = r#"{"setting":"preview"}"#;
        let fetched = r#"{"setting":"fetched"}"#;
        issue["fields"]["comment"]["comments"][0]["properties"] =
            json!([{"key": "config", "value": preview}]);
        let comments = json!([{
            "id": "fetched", "custom_comment": {"nested": ["fetched-custom-secret"]},
            "properties": [{"key": "config", "value": fetched}],
            "overlapping_field": preview,
            "created": "2026-10-18T12:34:56.123+0530",
            "body": compatibility_issue()["fields"]["description"].clone()
        }]);
        for (endpoint, body) in [
            ("serverInfo", json!({})),
            ("search", json!({"issues": [issue], "total": 1})),
            (
                "issue/COMPAT-1/comment",
                json!({"comments": comments.clone(), "startAt": 0, "total": 1}),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/latest/{endpoint}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();
        without_jira_credentials(|| {
            super::download_issues_to_dir(
                &Url::parse(&server.uri()).unwrap(),
                "project = COMPAT",
                1,
                false,
                &dir.path().to_path_buf(),
                super::DownloadIssueArtifactsOptions {
                    include_comments: true,
                    include_changelog: false,
                },
            )
        })
        .unwrap();
        let output: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("COMPAT-1").join("comments.json")).unwrap(),
        )
        .unwrap();
        let mut expected = comments;
        expected[0]["body"] = json!("description-secret");
        assert_eq!(output, expected);
        let text =
            std::fs::read_to_string(dir.path().join("COMPAT-1").join("comments.txt")).unwrap();
        assert_eq!(text, format!("{preview}\n\n{fetched}\n"));
    }

    #[tokio::test]
    async fn compressed_response_limits_count_decoded_bytes_and_obey_content_policy() {
        use std::io::Write;
        let server = MockServer::start().await;
        let value = json!({"description": "x".repeat(1024)});
        let decoded = serde_json::to_vec(&value).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&decoded).unwrap();
        let encoded = encoder.finish().unwrap();
        assert!(encoded.len() < 64 && decoded.len() > 64);
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "gzip")
                    .set_body_bytes(encoded),
            )
            .expect(3)
            .mount(&server)
            .await;
        for limits in [
            NetworkLimits::default(),
            NetworkLimits { no_timeouts: true, ..Default::default() },
            NetworkLimits { unlimited_response: true, ..Default::default() },
        ] {
            let result = limits.sync_scope(|| {
                let response =
                    super::build_http_client(false).unwrap().get(server.uri()).send().unwrap();
                super::jira_response_body(response, 64)
            });
            if limits.unlimited_response {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&result.unwrap()).unwrap(),
                    value
                );
            } else {
                assert!(result.unwrap_err().to_string().contains("decoded body limit"));
            }
        }
    }

    #[test]
    fn decoded_response_limit_accepts_exactly_the_limit_and_keeps_json_errors() {
        let response = http::Response::builder().body(vec![b'x'; 64]).unwrap().into();
        assert_eq!(super::jira_response_body(response, 64).unwrap(), vec![b'x'; 64]);
        let response = http::Response::builder().body(vec![b'x'; 65]).unwrap().into();
        assert!(super::jira_response_body(response, 64).is_err());
        let response = http::Response::builder().body("not JSON").unwrap().into();
        let error = super::jira_json(response).unwrap_err();
        assert!(error.to_string().contains("Invalid Jira JSON response"));
    }

    #[tokio::test]
    async fn comments_and_changelog_accept_underscored_project_keys() {
        let server = MockServer::start().await;
        for (suffix, body) in [
            ("comment", json!({"startAt":0,"total":1,"comments":[{"body":"preserved"}]})),
            ("changelog", json!({"values":[]})),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/latest/issue/MY_EXAMPLE_PROJECT-1/{suffix}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let base = Url::parse(&server.uri()).unwrap();
        let comments =
            without_jira_credentials(|| fetch_comments(&base, "MY_EXAMPLE_PROJECT-1", false))
                .unwrap();
        assert_eq!(comments[0]["body"], "preserved");
        without_jira_credentials(|| super::fetch_changelog(&base, "MY_EXAMPLE_PROJECT-1", false))
            .unwrap();
    }

    #[tokio::test]
    async fn shared_http_client_preserves_strict_and_insecure_tls_modes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for ignore_certs in [false, true] {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
            let config = rustls::ServerConfig::builder_with_provider(
                rustls::crypto::aws_lc_rs::default_provider().into(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(socket).await else { return false };
                let mut buffer = [0; 4096];
                assert!(stream.read(&mut buffer).await.unwrap() > 0);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
                true
            });
            let result = tokio::task::spawn_blocking(move || {
                let response = super::build_http_client(ignore_certs)
                    .unwrap()
                    .get(format!("https://{address}/"))
                    .timeout(std::time::Duration::from_secs(5))
                    .send();
                response.map(|r| r.text().unwrap())
            })
            .await
            .unwrap();
            if ignore_certs {
                assert_eq!(result.unwrap(), "{}");
            } else {
                assert!(result.unwrap_err().is_connect());
            }
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(5), server)
                    .await
                    .unwrap()
                    .unwrap(),
                ignore_certs
            );
        }
    }

    #[tokio::test]
    async fn shared_http_client_preserves_jira_artifacts_and_authentication() {
        let server = wiremock::MockServer::start().await;
        let issue = serde_json::json!({
            "self": format!("{}/jira/rest/api/latest/issue/TEST-1", server.uri()),
            "key": "TEST-1",
            "id": "10000",
            "fields": {
                "summary": "example",
                "customfield_123": {"nested": ["keep", 42, true]},
                "description": {
                    "type": "doc", "version": 1,
                    "content": [{"type": "paragraph", "content": [{"type": "text", "text": "description"}]}]
                }
            }
        });
        let changelog = serde_json::json!({"values": [{
            "author": {
                "accountId": "user-1", "active": true, "avatarUrls": null,
                "displayName": "Example", "emailAddress": null, "key": null,
                "name": null, "self": "https://jira.example.com/user/1", "timeZone": null
            },
            "created": "2026-10-18T00:00:00.000+0000",
            "items": [{"field": "description", "from": null, "fromString": "before", "to": null, "toString": "after"}]
        }]});
        for (endpoint, body) in [
            ("myself", serde_json::json!({"accountId": "user-1"})),
            ("search", serde_json::json!({"issues": [issue.clone()], "total": 1})),
            (
                "issue/TEST-1/comment",
                serde_json::json!({"startAt": 0, "total": 1, "comments": [{
                    "id": "1", "custom": "preserved",
                    "body": {"type": "doc", "version": 1, "content": [{
                        "type": "paragraph", "content": [{"type": "text", "text": "comment"}]
                    }]}
                }]}),
            ),
            ("issue/TEST-1/changelog", changelog.clone()),
        ] {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(format!("/jira/rest/api/latest/{endpoint}")))
                .and(wiremock::matchers::basic_auth("user@example.com", "test-token"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                super::download_issues_to_dir_with_options(
                    &Url::parse(&format!("{}/jira", server.uri())).unwrap(),
                    Some("project = TEST"),
                    10,
                    false,
                    dir.path(),
                    super::JiraFetchOptions {
                        include_comments: true,
                        include_changelog: true,
                        ..Default::default()
                    },
                )
            },
        )
        .unwrap();
        assert_eq!(paths.len(), 3);
        let read = |name| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(dir.path().join("TEST-1").join(name)).unwrap())
                .unwrap()
        };
        let mut expected_issue = issue;
        expected_issue["fields"]["description"] = serde_json::json!("description");
        assert_eq!(read("issue.json"), expected_issue);
        assert_eq!(
            read("comments.json"),
            serde_json::json!([{"id": "1", "custom": "preserved", "body": "comment"}])
        );
        assert_eq!(read("changelog.json"), changelog);
    }

    #[test]
    fn project_exclusions_are_case_insensitive_and_keep_ordering() {
        assert_eq!(
            super::excluding_projects(
                "project = APP ORDER BY updated DESC",
                &["arChive".into(), "test".into()]
            )
            .unwrap(),
            "(project = APP) AND project NOT IN (\"ARCHIVE\", \"TEST\") ORDER BY updated DESC"
        );
        assert!(
            super::excluding_projects("project = APP", &["bad\" OR project = APP".into()]).is_err()
        );
        assert_eq!(
            super::excluding_projects(
                "summary ~ '\" order by \"' ORDER\nBY updated",
                &["archived".into()]
            )
            .unwrap(),
            "(summary ~ '\" order by \"') AND project NOT IN (\"ARCHIVED\") ORDER\nBY updated"
        );
    }

    #[test]
    fn api_paths_preserve_context_and_explicit_versions() {
        for (base, expected) in [
            ("https://jira.example.com/jira", "/jira/rest/api/latest/search"),
            ("https://jira.example.com/proxy/rest/api/2", "/proxy/rest/api/2/search"),
            ("https://example.atlassian.net", "/rest/api/3/search"),
        ] {
            assert_eq!(
                super::jira_api_url(&Url::parse(base).unwrap(), "search").unwrap().path(),
                expected
            );
        }
        for url in ["https://jira.example.com/?x=1", "https://jira.example.com/jira#fragment"] {
            let error = super::jira_api_url(&Url::parse(url).unwrap(), "search").unwrap_err();
            assert!(error.to_string().contains("--url must not contain"));
        }
    }

    #[tokio::test]
    async fn access_checks_fail_before_issue_acquisition() {
        for status in [401, 403, 404, 302] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/jira/rest/api/latest/myself"))
                .respond_with(wiremock::ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let base = Url::parse(&format!("{}/jira", server.uri())).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let result = temp_env::with_vars(
                [("KF_JIRA_TOKEN", Some("test-token")), ("KF_JIRA_USER", None)],
                || {
                    super::download_issues_to_dir_with_options(
                        &base,
                        Some("project = APP"),
                        10,
                        false,
                        dir.path(),
                        Default::default(),
                    )
                },
            );
            assert!(result.is_err());
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    async fn site_url_with(
        base: &str,
        server_info: Option<wiremock::ResponseTemplate>,
    ) -> Option<String> {
        let server = wiremock::MockServer::start().await;
        let expected = u64::from(server_info.is_some());
        if let Some(response) = server_info {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/ex/jira/abc/rest/api/3/serverInfo"))
                .respond_with(response)
                .expect(1)
                .mount(&server)
                .await;
        }
        let url = Url::parse(&format!("{}{base}", server.uri())).unwrap();
        let site = temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || super::browser_site_url(&url, false),
        );
        assert_eq!(server.received_requests().await.unwrap().len() as u64, expected);
        site
    }

    #[tokio::test]
    async fn the_gateway_site_address_comes_from_server_info() {
        let info = wiremock::ResponseTemplate::new(200)
            .set_body_json(json!({"baseUrl": "https://example.atlassian.net/"}));

        let site = site_url_with("/ex/jira/abc/rest/api/3", Some(info)).await;

        assert_eq!(site.as_deref(), Some("https://example.atlassian.net"));
    }

    #[tokio::test]
    async fn other_urls_are_not_asked_for_a_site_address() {
        assert_eq!(site_url_with("/jira/rest/api/latest", None).await, None);
        assert_eq!(site_url_with("", None).await, None);
    }

    #[tokio::test]
    async fn an_unusable_site_address_is_ignored() {
        for response in [
            wiremock::ResponseTemplate::new(200).set_body_json(json!({"baseUrl": "javascript:x"})),
            wiremock::ResponseTemplate::new(200).set_body_json(json!({"baseUrl": "/relative"})),
            wiremock::ResponseTemplate::new(200).set_body_json(json!({"other": 1})),
            wiremock::ResponseTemplate::new(403),
        ] {
            assert_eq!(site_url_with("/ex/jira/abc/rest/api/3", Some(response)).await, None);
        }
    }

    #[tokio::test]
    async fn rate_limits_retry_and_then_stop_with_a_clear_error() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .expect(4)
            .mount(&server)
            .await;
        let result = without_jira_credentials(|| {
            super::fetch_issues(&Url::parse(&server.uri()).unwrap(), "project = APP", 10, false)
        });
        assert!(result.unwrap_err().to_string().contains("after 3 retries"));
    }

    #[tokio::test]
    async fn a_gateway_error_is_retried() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({"ok": 1})))
            .expect(1)
            .mount(&server)
            .await;
        let client = super::build_http_client(false).unwrap();
        let url = Url::parse(&format!("{}/x", server.uri())).unwrap();

        let response: serde_json::Value =
            super::jira_get(&client, &super::JiraAuth::Anonymous, url, "invalid JSON").unwrap();

        assert_eq!(response, json!({"ok": 1}));
    }

    /// A raw HTTP fixture for connection resets and bodies shorter than Content-Length.
    async fn serve_replies(replies: Vec<&'static [u8]>) -> Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for reply in replies {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await.unwrap();
                stream.write_all(reply).await.unwrap();
            }
        });
        Url::parse(&format!("http://{address}/")).unwrap()
    }

    #[tokio::test]
    async fn a_dropped_connection_or_interrupted_search_body_is_retried() {
        for first in [b"".as_slice(), b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{"] {
            let url = serve_replies(vec![
                first,
                b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"issues\":[]}",
            ])
            .await;
            let issues = tokio::task::spawn_blocking(move || {
                without_jira_credentials(|| fetch_issues(&url, "project = APP", 10, false))
            })
            .await
            .unwrap()
            .unwrap();
            assert!(issues.is_empty());
        }
    }

    #[tokio::test]
    async fn attachment_retries_share_one_budget_and_strip_the_url_from_errors() {
        let limited = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let url = serve_replies(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabcd",
            limited,
            limited,
            b"", // Drop the connection on the last allowed request.
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", // Any fifth attempt would succeed.
        ])
        .await
        .join("/file?signature=private-fixture")
        .unwrap();
        let client = super::build_download_client(false).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("file");
        let dest_for_task = dest.clone();
        let error = tokio::task::spawn_blocking(move || {
            super::download_attachment_with_retry(
                &client,
                &JiraAuth::Anonymous,
                &url,
                &dest_for_task,
                None,
            )
        })
        .await
        .unwrap()
        .unwrap_err();
        let transport = error.downcast_ref::<super::http_client::Error>().unwrap();
        assert!(transport.url().is_none(), "{error:#}");
        assert!(!format!("{error:#}").contains("private-fixture"));
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn an_attachment_cut_short_is_downloaded_again() {
        let url = serve_replies(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabcd",
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
        ])
        .await;
        let client = super::build_download_client(false).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("file");
        let dest_for_task = dest.clone();

        let complete = tokio::task::spawn_blocking(move || {
            super::download_attachment_with_retry(
                &client,
                &super::JiraAuth::Anonymous,
                &url,
                &dest_for_task,
                None,
            )
        })
        .await
        .unwrap()
        .unwrap();

        assert!(complete);
        assert_eq!(std::fs::read(&dest).unwrap(), b"0123456789");
    }
    use super::{
        JIRA_CHANGELOG_PAGE_SIZE, JIRA_COMMENTS_PAGE_SIZE, JiraAuth, extract_adf_text,
        extract_embedded_comments, fetch_comments, fetch_issues, fetch_issues_by_key,
        flatten_adf_fields, flatten_comment_bodies, is_adf,
    };
    use kingfisher_core::url::Url;
    use kingfisher_scanner::validation::limits::NetworkLimits;
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param, query_param_is_missing},
    };

    fn without_jira_credentials<T>(f: impl FnOnce() -> T) -> T {
        temp_env::with_vars([("KF_JIRA_USER", None::<&str>), ("KF_JIRA_TOKEN", None)], f)
    }

    fn with_jira_credentials<T>(f: impl FnOnce() -> T) -> T {
        temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            f,
        )
    }

    #[test]
    fn jira_auth_uses_basic_for_cloud_email_and_token() {
        temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                assert_eq!(
                    JiraAuth::from_env().expect("should accept email and token"),
                    JiraAuth::Basic {
                        user: "user@example.com".to_string(),
                        token: "test-token".to_string(),
                    }
                );
            },
        );
    }

    #[test]
    fn jira_auth_debug_never_reveals_the_token() {
        // `assert_eq!` prints the value on failure, so a derived Debug would
        // put credentials in test output and in any log that formats them.
        let basic = JiraAuth::Basic {
            user: "user@example.com".to_string(),
            token: "super-secret-token".to_string(),
        };
        let rendered = format!("{:?} {:?}", basic, JiraAuth::Bearer("super-secret-token".into()));

        assert!(!rendered.contains("super-secret-token"), "token leaked into Debug: {rendered}");
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("user@example.com"));
    }

    #[test]
    fn jira_auth_uses_bearer_when_user_is_unset() {
        temp_env::with_vars(
            [("KF_JIRA_USER", None), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                assert_eq!(
                    JiraAuth::from_env().expect("should accept a bare token"),
                    JiraAuth::Bearer("test-token".to_string())
                );
            },
        );
    }

    #[test]
    fn jira_auth_rejects_user_without_token() {
        temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", None)],
            || {
                let err = JiraAuth::from_env().expect_err("should reject user without token");
                assert!(err.to_string().contains("KF_JIRA_TOKEN"));
            },
        );
    }

    #[test]
    fn jira_auth_rejects_user_that_is_not_an_email() {
        temp_env::with_vars(
            [("KF_JIRA_USER", Some("not-an-email")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                let err = JiraAuth::from_env().expect_err("should reject non-email user");
                assert!(err.to_string().contains("email address"));
            },
        );
    }

    #[test]
    fn jira_auth_is_anonymous_without_credentials() {
        temp_env::with_vars([("KF_JIRA_USER", None::<&str>), ("KF_JIRA_TOKEN", None)], || {
            assert_eq!(
                JiraAuth::from_env().expect("should allow anonymous access"),
                JiraAuth::Anonymous
            );
        });
    }

    #[test]
    fn is_adf_detects_doc_root() {
        let doc = json!({"type": "doc", "version": 1, "content": []});
        assert!(is_adf(&doc));
        assert!(!is_adf(&json!({"type": "paragraph"})));
        assert!(!is_adf(&json!("not-a-doc")));
    }

    #[test]
    fn extract_adf_text_concatenates_adjacent_text_nodes() {
        let value = json!({
            "type": "doc",
            "version": 1,
            "content": [{
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": "sk-"},
                    {"type": "text", "text": "proj-123"}
                ]
            }]
        });
        let text = extract_adf_text(&value);
        assert_eq!(text.trim_end(), "sk-proj-123");
    }

    #[test]
    fn extract_adf_text_preserves_hard_breaks() {
        let value = json!({
            "type": "doc",
            "version": 1,
            "content": [{
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": "foo"},
                    {"type": "hardBreak"},
                    {"type": "text", "text": "bar"}
                ]
            }]
        });
        let text = extract_adf_text(&value);
        assert_eq!(text.trim_end(), "foo\nbar");
    }

    #[test]
    fn extract_adf_text_adds_paragraph_separator() {
        let value = json!({
            "type": "doc",
            "version": 1,
            "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": "first"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": "second"}]}
            ]
        });
        let text = extract_adf_text(&value);
        assert_eq!(text.trim_end(), "first\nsecond");
    }

    #[test]
    fn extract_adf_text_returns_empty_for_non_adf_values() {
        let value = json!("plain description string");
        let text = extract_adf_text(&value);
        assert_eq!(text, "");

        let number_value = json!(42);
        let number_text = extract_adf_text(&number_value);
        assert_eq!(number_text, "");

        let null_value = json!(null);
        let null_text = extract_adf_text(&null_value);
        assert_eq!(null_text, "");
    }

    #[test]
    fn extract_adf_text_handles_missing_content_fields() {
        let doc_without_content = json!({
            "type": "doc",
            "version": 1
        });
        let text = extract_adf_text(&doc_without_content);
        assert_eq!(text, "");

        let paragraph_without_content = json!({
            "type": "paragraph"
        });
        let para_text = extract_adf_text(&paragraph_without_content);
        assert_eq!(para_text, "");
    }

    #[test]
    fn extract_adf_text_handles_empty_doc() {
        let empty_doc = json!({
            "type": "doc",
            "version": 1,
            "content": []
        });
        let text = extract_adf_text(&empty_doc);
        assert_eq!(text, "");
    }

    #[test]
    fn extract_adf_text_handles_lists_and_code_blocks() {
        let value = json!({
            "type": "doc",
            "version": 1,
            "content": [
                {
                    "type": "bulletList",
                    "content": [
                        {
                            "type": "listItem",
                            "content": [{
                                "type": "paragraph",
                                "content": [{"type": "text", "text": "item1"}]
                            }]
                        },
                        {
                            "type": "listItem",
                            "content": [{
                                "type": "paragraph",
                                "content": [{"type": "text", "text": "item2"}]
                            }]
                        }
                    ]
                },
                {
                    "type": "codeBlock",
                    "content": [{"type": "text", "text": "code"}]
                }
            ]
        });
        let text = extract_adf_text(&value);
        assert_eq!(text.trim_end(), "item1\nitem2\ncode");
    }

    #[test]
    fn extract_adf_text_preserves_table_row_whitespace_rules() {
        let value = json!({
            "type": "doc",
            "version": 1,
            "content": [{
                "type": "tableRow",
                "content": [
                    {"type": "text", "text": "foo"},
                    {"type": "text", "text": "bar"},
                    {"type": "text", "text": " baz"}
                ]
            }]
        });
        let text = extract_adf_text(&value);
        assert_eq!(text.trim_end(), "foo bar baz");
    }

    #[test]
    fn flatten_adf_fields_converts_comment_bodies() {
        let mut issue_value = json!({
            "fields": {
                "comment": {
                    "comments": [
                        {
                            "body": {
                                "type": "doc",
                                "version": 1,
                                "content": [{
                                    "type": "paragraph",
                                    "content": [{"type": "text", "text": "secret"}]
                                }]
                            }
                        }
                    ]
                }
            }
        });
        flatten_adf_fields(&mut issue_value);
        let body = issue_value
            .pointer("/fields/comment/comments/0/body")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_eq!(body, "secret");
    }

    #[test]
    fn flatten_adf_fields_converts_description() {
        let mut issue_value = json!({
            "fields": {
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{
                        "type": "paragraph",
                        "content": [{"type": "text", "text": "desc"}]
                    }]
                }
            }
        });
        flatten_adf_fields(&mut issue_value);
        let desc =
            issue_value.pointer("/fields/description").and_then(|v| v.as_str()).unwrap_or("");
        assert_eq!(desc, "desc");
    }

    #[test]
    fn flatten_adf_fields_leaves_plain_description() {
        let mut issue_value = json!({
            "fields": {
                "description": "plain description"
            }
        });
        flatten_adf_fields(&mut issue_value);
        let desc =
            issue_value.pointer("/fields/description").and_then(|v| v.as_str()).unwrap_or("");
        assert_eq!(desc, "plain description");
    }

    #[test]
    fn flatten_adf_fields_handles_missing_description() {
        let mut issue_value = json!({
            "fields": {
                "summary": "no description here"
            }
        });
        flatten_adf_fields(&mut issue_value);
        assert!(issue_value.pointer("/fields/description").is_none());
    }

    #[test]
    fn flatten_comment_bodies_converts_adf_comment_bodies() {
        let mut comments = vec![json!({
            "id": "1",
            "body": {
                "type": "doc",
                "version": 1,
                "content": [{
                    "type": "paragraph",
                    "content": [{"type": "text", "text": "ghp_test_secret"}]
                }]
            }
        })];

        flatten_comment_bodies(&mut comments);

        assert_eq!(comments[0].pointer("/body"), Some(&json!("ghp_test_secret")));
    }

    #[test]
    fn extract_embedded_comments_preserves_empty_comment_arrays() {
        let issue: super::JiraIssue = serde_json::from_value(json!({
            "self": "https://jira.example.com/rest/api/latest/issue/TEST-1",
            "key": "TEST-1",
            "id": "10000",
            "fields": {
                "comment": {
                    "comments": [],
                    "self": "https://jira.example.com/rest/api/latest/issue/TEST-1/comment",
                    "maxResults": 0,
                    "total": 0,
                    "startAt": 0
                }
            }
        }))
        .expect("issue should deserialize");

        let (comments, is_complete) = extract_embedded_comments(&issue)
            .expect("embedded comments should serialize")
            .expect("comment wrapper should deserialize");

        assert!(comments.is_empty());
        assert!(is_complete);
    }

    #[test]
    fn extract_embedded_comments_marks_partial_comment_pages_incomplete() {
        let issue: super::JiraIssue = serde_json::from_value(json!({
            "self": "https://jira.example.com/rest/api/latest/issue/TEST-1",
            "key": "TEST-1",
            "id": "10000",
            "fields": {
                "comment": {
                    "comments": [
                        {
                            "self": "https://jira.example.com/rest/api/latest/issue/TEST-1/comment/1",
                            "id": "1",
                            "body": "first"
                        }
                    ],
                    "self": "https://jira.example.com/rest/api/latest/issue/TEST-1/comment",
                    "maxResults": 1,
                    "total": 2,
                    "startAt": 0
                }
            }
        }))
        .expect("issue should deserialize");

        let (_comments, is_complete) = extract_embedded_comments(&issue)
            .expect("embedded comments should serialize")
            .expect("comment wrapper should deserialize");

        assert!(!is_complete);
    }

    #[test]
    fn issue_key_validation_accepts_keys_and_numeric_issue_ids() {
        for issue_key in [
            "TEST-1",
            "project42-123",
            "12345",
            "PRODUCT_2013-123",
            "MY_EXAMPLE_PROJECT-1",
            "A_20_A091-15",
        ] {
            super::validate_issue_key(issue_key).expect("valid Jira issue key or ID");
        }
    }

    #[test]
    fn comments_and_changelog_reject_invalid_issue_keys_without_echoing_input() {
        let jira_url = Url::parse("https://jira.example.com").unwrap();
        for issue_key in [
            "",
            "../TEST-1",
            "TEST-1/comment",
            "TEST-1?token=secret",
            "TEST-1#fragment",
            "TÉST-1",
            "TEST-1\nforged-log-entry",
            "TEST-1%2Fcomment",
        ] {
            let comments_error = fetch_comments(&jira_url, issue_key, false)
                .expect_err("invalid issue key must be rejected before making a request");
            let changelog_error = super::fetch_changelog(&jira_url, issue_key, false)
                .expect_err("invalid issue key must be rejected before making a request");
            assert_eq!(comments_error.to_string(), "Invalid Jira issue key");
            assert_eq!(changelog_error.to_string(), "Invalid Jira issue key");
        }
    }

    #[tokio::test]
    async fn fetch_changelog_paginates_and_accepts_anonymous_authors() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        let author = json!({"active": true, "displayName": "Dev", "self": "https://jira/u/1"});
        for (start, values, is_last) in [
            ("0", json!([{"author": author, "created": "c1", "items": []}]), false),
            ("1", json!([{"created": "c2", "items": [{"field": "summary"}]}]), true),
        ] {
            Mock::given(method("GET"))
                .and(path("/rest/api/latest/issue/TEST-1/changelog"))
                .and(query_param("startAt", start))
                .and(query_param("maxResults", JIRA_CHANGELOG_PAGE_SIZE.to_string()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "values": values, "startAt": start.parse::<u64>().unwrap(),
                    "maxResults": JIRA_CHANGELOG_PAGE_SIZE, "total": 2, "isLast": is_last
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        let changelog = without_jira_credentials(|| {
            super::fetch_changelog(&Url::parse(&server.uri()).unwrap(), "TEST-1", false)
        })
        .unwrap();
        assert_eq!(changelog.histories.len(), 2);
        assert!(changelog.histories[0].author.is_some());
        assert!(changelog.histories[1].author.is_none());
        // Anonymous entries omit the author rather than serializing null.
        let serialized = serde_json::to_value(&changelog).unwrap();
        assert!(serialized["values"][1].get("author").is_none());
    }

    #[tokio::test]
    async fn fetch_changelog_rejects_an_empty_non_final_page() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/TEST-1/changelog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "values": [], "startAt": 0, "maxResults": JIRA_CHANGELOG_PAGE_SIZE,
                "total": 5, "isLast": false
            })))
            .expect(1)
            .mount(&server)
            .await;
        let error = without_jira_credentials(|| {
            super::fetch_changelog(&Url::parse(&server.uri()).unwrap(), "TEST-1", false)
        })
        .unwrap_err();
        assert!(error.to_string().contains("empty page before the last page"), "{error:#}");
    }

    #[tokio::test]
    async fn fetch_comments_paginates_all_pages() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/TEST-1/comment"))
            .and(query_param("startAt", "0"))
            .and(query_param("maxResults", JIRA_COMMENTS_PAGE_SIZE.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "comments": [
                    {"id": "1", "body": "first"},
                    {"id": "2", "body": "second"}
                ],
                "startAt": 0,
                "maxResults": JIRA_COMMENTS_PAGE_SIZE,
                "total": 3
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/TEST-1/comment"))
            .and(query_param("startAt", "2"))
            .and(query_param("maxResults", JIRA_COMMENTS_PAGE_SIZE.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "comments": [
                    {"id": "3", "body": "third"}
                ],
                "startAt": 2,
                "maxResults": JIRA_COMMENTS_PAGE_SIZE,
                "total": 3
            })))
            .mount(&server)
            .await;

        let comments = without_jira_credentials(|| {
            fetch_comments(&Url::parse(&server.uri()).expect("server URL"), "TEST-1", false)
        })
        .expect("comments should be fetched");

        assert_eq!(comments.len(), 3);
        assert_eq!(comments[0].pointer("/body"), Some(&json!("first")));
        assert_eq!(comments[2].pointer("/body"), Some(&json!("third")));
    }

    #[tokio::test]
    async fn fetch_comments_preserves_base_path() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/jira/rest/api/latest/issue/TEST-1/comment"))
            .and(query_param("startAt", "0"))
            .and(query_param("maxResults", JIRA_COMMENTS_PAGE_SIZE.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "comments": [
                    {"id": "1", "body": "first"}
                ],
                "startAt": 0,
                "maxResults": JIRA_COMMENTS_PAGE_SIZE,
                "total": 1
            })))
            .mount(&server)
            .await;

        let jira_url = Url::parse(&format!("{}/jira", server.uri())).expect("server URL");
        let comments = without_jira_credentials(|| fetch_comments(&jira_url, "TEST-1", false))
            .expect("comments should be fetched");

        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].pointer("/body"), Some(&json!("first")));
    }

    fn issue_page(first_id: usize, count: usize) -> Vec<serde_json::Value> {
        (first_id..first_id + count)
            .map(|n| {
                json!({
                    "self": format!("https://jira.example.com/rest/api/latest/issue/TEST-{n}"),
                    "key": format!("TEST-{n}"),
                    "id": n.to_string(),
                    "fields": {"summary": format!("issue {n}")}
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn fetch_issues_pages_beyond_a_single_request() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param_is_missing("startAt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 150,
                "maxResults": 100,
                "startAt": 0,
                "issues": issue_page(1, 100)
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("startAt", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 150,
                "maxResults": 50,
                "startAt": 100,
                "issues": issue_page(101, 50)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues(&jira_url, "project = TEST", 150, false))
                .expect("issues should be fetched");

        assert_eq!(issues.len(), 150);
        assert_eq!(issues[0].key, "TEST-1");
        assert_eq!(issues[149].key, "TEST-150");
    }

    #[tokio::test]
    async fn fetch_issues_stops_when_the_cursor_dries_up() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param_is_missing("nextPageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 10_000,
                "maxResults": 100,
                "startAt": 0,
                "issues": issue_page(1, 100),
                "next_page_token": "abc123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        // The cursor dries up without a "last page" flag, so the mock may only
        // be hit once: reusing the spent token would loop here forever.
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("nextPageToken", "abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 10_000,
                "maxResults": 100,
                "startAt": 0,
                "issues": issue_page(101, 50)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues = without_jira_credentials(|| {
            fetch_issues(&jira_url, "project = TEST", usize::MAX, false)
        })
        .expect("issues should be fetched");

        assert_eq!(issues.len(), 150);
    }

    #[tokio::test]
    async fn fetch_issues_unbounded_stops_on_the_last_page() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        // `--all` passes usize::MAX: only "last page" may stop the loop.
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param_is_missing("startAt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 130,
                "maxResults": 100,
                "startAt": 0,
                "issues": issue_page(1, 100)
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("startAt", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 130,
                "maxResults": 100,
                "startAt": 100,
                "issues": issue_page(101, 30)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues = without_jira_credentials(|| {
            fetch_issues(&jira_url, "project = TEST", usize::MAX, false)
        })
        .expect("issues should be fetched");

        assert_eq!(issues.len(), 130);
        assert_eq!(issues[129].key, "TEST-130");
    }

    #[tokio::test]
    async fn fetch_issues_stops_at_max_results() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("maxResults", "40"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 500,
                "maxResults": 40,
                "startAt": 0,
                "issues": issue_page(1, 40)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues(&jira_url, "project = TEST", 40, false))
                .expect("issues should be fetched");

        assert_eq!(issues.len(), 40);
    }

    #[tokio::test]
    async fn fetch_issues_propagates_errors_instead_of_truncating() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param_is_missing("startAt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 150,
                "maxResults": 100,
                "startAt": 0,
                "issues": issue_page(1, 100)
            })))
            .mount(&server)
            .await;

        // Returning the first page as the whole result set would under-report
        // findings with no signal to the user.
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("startAt", "100"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let result =
            without_jira_credentials(|| fetch_issues(&jira_url, "project = TEST", 150, false));

        assert!(result.is_err(), "a mid-pagination failure must not be reported as success");
    }

    #[tokio::test]
    async fn fetch_issues_requests_all_fields() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        // Unset, Cloud substitutes a minimal field set and drops descriptions.
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("fields", "*all"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 1,
                "maxResults": 50,
                "startAt": 0,
                "issues": [{
                    "self": "https://jira.example.com/rest/api/latest/issue/TEST-1",
                    "key": "TEST-1",
                    "id": "10000",
                    "fields": {
                        "summary": "example",
                        "description": "AKIAIOSFODNN7EXAMPLE"
                    }
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues(&jira_url, "project = TEST", 50, false))
                .expect("issues should be fetched");

        assert_eq!(issues.len(), 1);
        // Must survive into the scanned artifact, not just the HTTP response.
        let issue_value = super::normalize_issue(&issues[0]).expect("issue should normalize");
        assert_eq!(
            issue_value.pointer("/fields/description").and_then(|v| v.as_str()),
            Some("AKIAIOSFODNN7EXAMPLE")
        );
    }

    fn walked_issue(key: &str) -> serde_json::Value {
        json!({
            "self": format!("https://jira.example.com/rest/api/latest/issue/{key}"),
            "key": key,
            "id": "10000",
            "fields": {"summary": "example", "description": "AKIAIOSFODNN7EXAMPLE"}
        })
    }

    async fn mount_walked_issues(server: &MockServer, project: &str, numbers: &[u64]) {
        for number in numbers {
            let key = format!("{project}-{number}");
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/latest/issue/{key}")))
                .and(query_param("fields", "*all"))
                .respond_with(ResponseTemplate::new(200).set_body_json(walked_issue(&key)))
                .mount(server)
                .await;
        }
    }

    #[tokio::test]
    async fn key_walk_reads_existing_keys_and_skips_gaps_up_to_the_last_number() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        // The project starts at 3, has a gap at 4 and a 403 at 5; 9 lies past the last number.
        mount_walked_issues(&server, "OLD", &[3, 6, 7, 9]).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/OLD-5"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/OLD-9"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues_by_key(&jira_url, "OLD", Some(8), 100, false))
                .expect("walk should succeed");

        let keys: Vec<_> = issues.iter().map(|issue| issue.key.as_str()).collect();
        assert_eq!(keys, ["OLD-3", "OLD-6", "OLD-7"]);
    }

    #[tokio::test]
    async fn key_walk_without_a_last_number_stops_after_a_run_of_missing_keys() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_walked_issues(&server, "OLD", &[1, 2, 10]).await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues_by_key(&jira_url, "OLD", None, 100, false))
                .expect("walk should succeed");

        assert_eq!(issues.len(), 3);
        let requests = server.received_requests().await.unwrap();
        // 10 keys up to the last issue, then 300 misses, rounded up to whole batches.
        assert!(requests.len() >= 310 && requests.len() < 330, "{} requests", requests.len());
    }

    #[tokio::test]
    async fn key_walk_leaves_moved_issues_to_their_new_project() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_walked_issues(&server, "OLD", &[1, 3]).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/OLD-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(walked_issue("NEW-41")))
            .mount(&server)
            .await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues_by_key(&jira_url, "OLD", Some(3), 100, false))
                .expect("walk should succeed");

        let keys: Vec<_> = issues.iter().map(|issue| issue.key.as_str()).collect();
        assert_eq!(keys, ["OLD-1", "OLD-3"]);
    }

    #[tokio::test]
    async fn key_walk_stops_at_max_results() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_walked_issues(&server, "OLD", &(1..=30).collect::<Vec<_>>()).await;

        let jira_url = Url::parse(&server.uri()).expect("server URL");
        let issues =
            without_jira_credentials(|| fetch_issues_by_key(&jira_url, "OLD", Some(30), 12, false))
                .expect("walk should succeed");

        assert_eq!(issues.len(), 12);
        assert!(server.received_requests().await.unwrap().len() < 30);
    }

    #[tokio::test]
    async fn key_walk_fails_on_authentication_errors_and_bad_project_keys() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(401)).mount(&server).await;
        let jira_url = Url::parse(&server.uri()).expect("server URL");

        let error =
            without_jira_credentials(|| fetch_issues_by_key(&jira_url, "OLD", Some(3), 100, false))
                .unwrap_err();
        assert!(error.to_string().contains("authentication"));

        for project in ["OLD-1", "../OLD", ""] {
            let result = without_jira_credentials(|| {
                fetch_issues_by_key(&jira_url, project, Some(3), 100, false)
            });
            assert!(result.is_err(), "{project:?} must be rejected");
        }
    }

    #[tokio::test]
    async fn key_walk_issues_are_written_next_to_searched_ones_without_duplicates() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_walked_issues(&server, "OLD", &[1, 2]).await;
        for (endpoint, body) in [
            ("myself", json!({"accountId": "user-1"})),
            (
                "search",
                json!({"issues": [walked_issue("OLD-2"), walked_issue("LIVE-1")], "total": 2}),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/latest/{endpoint}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();

        let paths = with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = LIVE"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions {
                    walk_projects: vec!["OLD".to_string()],
                    walk_max_number: Some(3),
                    ..Default::default()
                },
            )
        })
        .unwrap();

        assert_eq!(paths.len(), 3);
        for key in ["OLD-1", "OLD-2", "LIVE-1"] {
            assert!(dir.path().join(key).join("issue.json").is_file(), "{key} missing");
        }
    }

    #[tokio::test]
    async fn only_walked_projects_need_no_jql_search() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_walked_issues(&server, "OLD", &[1]).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/myself"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accountId": "u"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                None,
                10,
                false,
                dir.path(),
                super::JiraFetchOptions {
                    walk_projects: vec!["OLD".to_string()],
                    walk_max_number: Some(2),
                    ..Default::default()
                },
            )
        })
        .unwrap();

        assert_eq!(paths.len(), 1);
    }

    fn rich_text_issue() -> serde_json::Value {
        let link = |label: &str, href: &str| {
            json!({"type": "text", "text": label,
                   "marks": [{"type": "link", "attrs": {"href": href}}]})
        };
        json!({
            "self": "https://jira.example.com/rest/api/3/issue/RICH-1",
            "key": "RICH-1",
            "id": "10001",
            "fields": {
                "summary": "plain",
                "description": {"type": "doc", "version": 1, "content": [
                    {"type": "paragraph", "content": [
                        {"type": "text", "text": "see "},
                        link("Open", "https://hooks.example/T0/B0/DESCRIPTIONSECRET")
                    ]}
                ]},
                "customfield_9": {"type": "doc", "version": 1, "content": [
                    {"type": "inlineCard", "attrs": {"url": "https://card.example/?token=CARDSECRET"}}
                ]},
                "environment": {"type": "doc", "version": 1, "content": [
                    {"type": "paragraph", "attrs": {"localId": "abc-123"},
                     "content": [{"type": "text", "text": "no links"}]}
                ]},
                "comment": {
                    "self": "https://jira.example.com/rest/api/3/issue/RICH-1/comment",
                    "startAt": 0, "maxResults": 1, "total": 1,
                    "comments": [{
                        "self": "https://jira.example.com/rest/api/3/issue/RICH-1/comment/7",
                        "id": "7",
                        "body": {"type": "doc", "version": 1, "content": [
                            {"type": "paragraph", "content": [
                                link("here", "https://hooks.example/COMMENTSECRET")
                            ]}
                        ]},
                        "created": "2026-10-18T12:34:56.123+0530",
                        "updated": "2026-10-19T01:02:03Z"
                    }]
                }
            }
        })
    }

    async fn mount_search_returning(server: &MockServer, issues: serde_json::Value) {
        for (endpoint, body) in [
            ("myself", json!({"accountId": "user-1"})),
            ("search", json!({"issues": issues, "total": 1})),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/latest/{endpoint}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(server)
                .await;
        }
    }

    #[tokio::test]
    async fn link_and_card_urls_stay_scannable_next_to_the_flattened_text() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_search_returning(&server, json!([rich_text_issue()])).await;
        let dir = tempfile::tempdir().unwrap();

        with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = RICH"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions { include_comments: true, ..Default::default() },
            )
        })
        .unwrap();

        let read = |name: &str| {
            std::fs::read_to_string(dir.path().join("RICH-1").join(name)).unwrap_or_default()
        };
        let flattened = read("issue.json");
        assert!(flattened.contains("see Open"));
        assert!(!flattened.contains("DESCRIPTIONSECRET"));
        assert!(!read("comments.json").contains("COMMENTSECRET"));

        let attributes: serde_json::Value =
            serde_json::from_str(&read("rich-text-attributes.json")).unwrap();
        let entry = |key: &str| attributes[key].to_string();
        assert!(entry("/fields/description").contains("DESCRIPTIONSECRET"));
        assert!(entry("/fields/customfield_9").contains("CARDSECRET"));
        assert!(entry("/comments/7/body").contains("COMMENTSECRET"));
        // A document with only layout attributes (such as a paragraph id) leaves no entry.
        assert!(attributes.get("/fields/environment").is_none());
    }

    #[tokio::test]
    async fn text_that_json_escapes_is_also_written_unescaped() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        let paragraph = |text: &str| {
            json!({"type": "doc", "version": 1, "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": text}]}
            ]})
        };
        let mut issue = rich_text_issue();
        issue["fields"] = json!({
            "summary": "plain",
            "description": paragraph("{ \"apiKey\": \"DESCRIPTIONVALUE\" }"),
            "comment": {
                "self": "https://jira.example.com/rest/api/3/issue/RICH-1/comment",
                "startAt": 0, "maxResults": 2, "total": 2,
                "comments": [
                    {"self": "https://jira.example.com/rest/api/3/issue/RICH-1/comment/7",
                     "id": "7", "body": paragraph("{ \"apiKey\": \"COMMENTVALUE\" }")},
                    {"self": "https://jira.example.com/rest/api/3/issue/RICH-1/comment/8",
                     "id": "8", "body": paragraph("nothing to escape")}
                ]
            }
        });
        mount_search_returning(&server, json!([issue])).await;
        let dir = tempfile::tempdir().unwrap();

        with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = RICH"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions { include_comments: true, ..Default::default() },
            )
        })
        .unwrap();

        let read = |name: &str| {
            std::fs::read_to_string(dir.path().join("RICH-1").join(name)).unwrap_or_default()
        };
        assert!(read("issue.json").contains(r#"\"apiKey\": \"DESCRIPTIONVALUE\""#));
        assert_eq!(read("issue.txt"), "{ \"apiKey\": \"DESCRIPTIONVALUE\" }\n");
        // Only the comment that JSON escapes is repeated, and the issue file leaves them out.
        assert_eq!(read("comments.txt"), "{ \"apiKey\": \"COMMENTVALUE\" }\n");
        assert!(!read("issue.txt").contains("COMMENTVALUE"));
    }

    #[tokio::test]
    async fn embedded_comment_properties_stay_scannable_with_or_without_include_comments() {
        let server = MockServer::start().await;
        let issue = json!({
            "self": "https://jira.example.com/rest/api/3/issue/EMB-1", "key": "EMB-1", "id": "1",
            "fields": {"summary": "plain", "comment": {
                "self": "https://jira.example.com/rest/api/3/issue/EMB-1/comment",
                "startAt": 0, "maxResults": 1, "total": 1,
                "comments": [{
                    "self": "https://jira.example.com/rest/api/3/issue/EMB-1/comment/1",
                    "id": "1", "body": "he pasted {\"apiKey\": \"VALUE\"}",
                    "properties": [{"key": "config", "value": "{\"setting\": \"EMBEDDED\"}"}]
                }]
            }}
        });
        mount_search_returning(&server, json!([issue])).await;
        for (include_comments, file) in [(false, "issue.txt"), (true, "comments.txt")] {
            let dir = tempfile::tempdir().unwrap();
            with_jira_credentials(|| {
                super::download_issues_to_dir_with_options(
                    &Url::parse(&server.uri()).unwrap(),
                    Some("project = EMB"),
                    10,
                    false,
                    dir.path(),
                    super::JiraFetchOptions { include_comments, ..Default::default() },
                )
            })
            .unwrap();

            let text = std::fs::read_to_string(dir.path().join("EMB-1").join(file)).unwrap();
            assert_eq!(text, "he pasted {\"apiKey\": \"VALUE\"}\n\n{\"setting\": \"EMBEDDED\"}\n");
        }
    }

    #[tokio::test]
    async fn changelog_text_that_json_escapes_is_also_written_unescaped() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        mount_search_returning(&server, json!([walked_issue("CHG-1")])).await;
        let removed = "{\"type\": \"service_account\",\n \"client_email\": \"svc@example.test\"}";
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/CHG-1/changelog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "values": [{"created": "c1", "items": [
                    {"field": "description", "fromString": removed, "toString": "removed"},
                    {"field": "summary", "fromString": "plain", "toString": "plain too"}
                ]}],
                "isLast": true, "total": 1
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = CHG"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions { include_changelog: true, ..Default::default() },
            )
        })
        .unwrap();

        let read = |name: &str| std::fs::read_to_string(dir.path().join("CHG-1").join(name));
        assert!(read("changelog.json").unwrap().contains(r#"\"service_account\""#));
        assert_eq!(read("changelog.txt").unwrap(), format!("{removed}\n"));
    }

    #[tokio::test]
    async fn issues_without_link_attributes_write_no_attributes_file() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        let mut issue = rich_text_issue();
        issue["fields"] =
            json!({"summary": "plain", "environment": issue["fields"]["environment"]});
        mount_search_returning(&server, json!([issue])).await;
        let dir = tempfile::tempdir().unwrap();

        with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = RICH"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions::default(),
            )
        })
        .unwrap();

        assert!(dir.path().join("RICH-1").join("issue.json").is_file());
        assert!(!dir.path().join("RICH-1").join("rich-text-attributes.json").exists());
    }

    #[tokio::test]
    async fn an_empty_jql_is_still_sent_as_a_search() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/myself"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accountId": "u"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/search"))
            .and(query_param("jql", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issues": [walked_issue("ALL-1")], "total": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some(""),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions::default(),
            )
        })
        .unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn issues_of_a_page_are_on_disk_even_when_a_later_page_fails() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        Mock::given(method("GET"))
            .and(path("/rest/api/3/myself"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accountId": "u"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/search/jql"))
            .and(query_param("nextPageToken", "t"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/search/jql"))
            .and(query_param_is_missing("nextPageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issues": [walked_issue("STR-1")], "nextPageToken": "t"
            })))
            .mount(&server)
            .await;

        let result = with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&format!("{}/rest/api/3", server.uri())).unwrap(),
                Some("project = STR"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions::default(),
            )
        });

        // Collecting every page first would have left nothing on disk.
        assert!(result.is_err());
        assert!(dir.path().join("STR-1").join("issue.json").is_file());
    }

    #[tokio::test]
    async fn the_extras_of_several_issues_are_fetched_at_the_same_time() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;
        let issues: Vec<_> = (1..=12).map(|n| walked_issue(&format!("PAR-{n}"))).collect();
        mount_search_returning(&server, json!(issues)).await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(r"^/rest/api/latest/issue/PAR-\d+/changelog$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"values": [], "isLast": true, "total": 0}))
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .expect(12)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let started = std::time::Instant::now();

        let paths = with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = PAR"),
                100,
                false,
                dir.path(),
                super::JiraFetchOptions { include_changelog: true, ..Default::default() },
            )
        })
        .unwrap();

        // One after the other this takes 12 x 300 ms.
        assert!(
            started.elapsed() < std::time::Duration::from_millis(2400),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(paths.len(), 24);
        let first: Vec<_> = paths
            .iter()
            .take(4)
            .map(|p| p.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(first, ["PAR-1", "PAR-1", "PAR-2", "PAR-2"]);
    }

    fn attachment_entry(
        server: &MockServer,
        id: u64,
        name: &str,
        size: Option<u64>,
    ) -> serde_json::Value {
        let mut entry = json!({
            "id": id.to_string(),
            "filename": name,
            "content": format!("{}/jira/rest/api/latest/attachment/content/{id}", server.uri())
        });
        if let Some(size) = size {
            entry["size"] = json!(size);
        }
        entry
    }

    async fn mount_issue_with_attachments(server: &MockServer, attachments: serde_json::Value) {
        let issue = json!({
            "self": format!("{}/jira/rest/api/latest/issue/TEST-1", server.uri()),
            "key": "TEST-1",
            "id": "10000",
            "fields": {"summary": "example", "attachment": attachments}
        });
        for (endpoint, body) in [
            ("myself", json!({"accountId": "user-1"})),
            ("search", json!({"issues": [issue], "total": 1})),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/jira/rest/api/latest/{endpoint}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(server)
                .await;
        }
    }

    fn download_attachments_with(
        server: &MockServer,
        dir: &Path,
        include_attachments: bool,
        max_attachment_bytes: Option<u64>,
    ) -> anyhow::Result<Vec<PathBuf>> {
        temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                super::download_issues_to_dir_with_options(
                    &Url::parse(&format!("{}/jira", server.uri())).unwrap(),
                    Some("project = TEST"),
                    10,
                    false,
                    dir,
                    super::JiraFetchOptions {
                        include_attachments,
                        max_attachment_bytes,
                        ..Default::default()
                    },
                )
            },
        )
    }

    const CONTENT_501: &str = "/jira/rest/api/latest/attachment/content/501";

    #[tokio::test]
    async fn attachments_are_not_downloaded_unless_enabled() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([attachment_entry(&server, 501, "a.txt", Some(9))]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), false, None).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn attachments_are_downloaded_without_the_media_redirect() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([attachment_entry(&server, 501, "config.txt", Some(11))]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .and(query_param("redirect", "false"))
            .and(wiremock::matchers::basic_auth("user@example.com", "test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"file-bytes!".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, None).unwrap();

        let expected = dir.path().join("TEST-1").join("attachments").join("501-config.txt");
        assert_eq!(paths.len(), 2);
        assert!(paths.contains(&expected));
        assert_eq!(std::fs::read(expected).unwrap(), b"file-bytes!");
    }

    #[tokio::test]
    async fn attachments_over_the_size_limit_are_skipped_without_a_request() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([attachment_entry(&server, 501, "big.bin", Some(100))]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, Some(5)).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn attachments_larger_than_announced_leave_no_file() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([attachment_entry(&server, 501, "big.bin", None)]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 10]))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, Some(5)).unwrap();

        assert_eq!(paths.len(), 1);
        assert!(!dir.path().join("TEST-1").join("attachments").join("501-big.bin").exists());
    }

    #[tokio::test]
    async fn a_content_url_on_another_host_is_replaced_by_the_api_url() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([{"id": 501, "filename": "a.txt", "content": "https://evil.example/x"}]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, None).unwrap();

        assert_eq!(paths.len(), 2);
    }

    #[tokio::test]
    async fn malformed_attachment_entries_are_ignored() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([{"id": "../1", "filename": "x"}, {"id": 501}, "text", {"id": true, "filename": "y"}]),
        )
        .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, None);

        assert_eq!(paths.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn attachment_names_cannot_escape_the_attachments_directory() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([attachment_entry(&server, 501, "../../etc/passwd", None)]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".to_vec()))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, None).unwrap();

        let saved = paths.last().unwrap();
        assert_eq!(saved.parent().unwrap(), dir.path().join("TEST-1").join("attachments"));
        assert_eq!(saved.file_name().unwrap(), "501-_.._etc_passwd");
    }

    #[tokio::test]
    async fn a_failed_attachment_download_is_skipped_and_leaves_no_file() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([attachment_entry(&server, 501, "a.txt", None)]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server, dir.path(), true, None).unwrap();

        assert_eq!(paths, [dir.path().join("TEST-1").join("issue.json")]);
        assert!(!dir.path().join("TEST-1").join("attachments").join("501-a.txt").exists());
    }

    #[tokio::test]
    async fn attachments_with_a_skipped_extension_are_never_requested() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(
            &server,
            json!([
                attachment_entry(&server, 501, "notes.txt", Some(3)),
                attachment_entry(&server, 502, "VID_20261117.MP4", Some(3)),
            ]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(CONTENT_501))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"abc".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jira/rest/api/latest/attachment/content/502"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                super::download_issues_to_dir_with_options(
                    &Url::parse(&format!("{}/jira", server.uri())).unwrap(),
                    Some("project = TEST"),
                    10,
                    false,
                    dir.path(),
                    super::JiraFetchOptions {
                        include_attachments: true,
                        path_selection: crate::path_selection::PathSelection {
                            exclude_extensions: vec!["mp4".into()],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )
            },
        )
        .unwrap();

        let names: Vec<_> =
            paths.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["issue.json", "501-notes.txt"]);
    }

    fn download_with_project_properties(
        server: &MockServer,
        dir: &Path,
        include_project_properties: bool,
    ) -> anyhow::Result<Vec<PathBuf>> {
        temp_env::with_vars(
            [("KF_JIRA_USER", Some("user@example.com")), ("KF_JIRA_TOKEN", Some("test-token"))],
            || {
                super::download_issues_to_dir_with_options(
                    &Url::parse(&format!("{}/jira", server.uri())).unwrap(),
                    Some("project = TEST"),
                    10,
                    false,
                    dir,
                    super::JiraFetchOptions { include_project_properties, ..Default::default() },
                )
            },
        )
    }

    const PROJECT_PROPERTIES: &str = "/jira/rest/api/latest/project/TEST/properties";

    #[tokio::test]
    async fn project_properties_are_not_requested_unless_enabled() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(&server, json!([])).await;
        Mock::given(method("GET"))
            .and(path(PROJECT_PROPERTIES))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_project_properties(&server, dir.path(), false).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn project_properties_are_exported_once_per_project() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(&server, json!([])).await;
        Mock::given(method("GET"))
            .and(path(PROJECT_PROPERTIES))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keys": [{"key": "app.config"}, {"key": "my key"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{PROJECT_PROPERTIES}/app.config")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    json!({"key": "app.config", "value": {"appToken": "token-value"}}),
                ),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{PROJECT_PROPERTIES}/my%20key")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"key": "my key", "value": 7})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_project_properties(&server, dir.path(), true).unwrap();

        // The project directory is named after the project, so findings link to its page.
        let file = dir.path().join("TEST").join("project-properties.json");
        assert_eq!(paths.last(), Some(&file));
        let properties: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(properties["app.config"]["appToken"], "token-value");
        assert_eq!(properties["my key"], 7);
    }

    #[tokio::test]
    async fn unreadable_or_empty_project_properties_write_nothing() {
        for listing in [
            ResponseTemplate::new(403),
            ResponseTemplate::new(200).set_body_json(json!({"keys": []})),
        ] {
            let server = MockServer::start().await;
            mount_issue_with_attachments(&server, json!([])).await;
            Mock::given(method("GET"))
                .and(path(PROJECT_PROPERTIES))
                .respond_with(listing)
                .expect(1)
                .mount(&server)
                .await;
            let dir = tempfile::tempdir().unwrap();

            let paths = download_with_project_properties(&server, dir.path(), true).unwrap();

            assert_eq!(paths.len(), 1);
            assert!(!dir.path().join("TEST").exists());
        }
    }

    #[tokio::test]
    async fn a_project_directory_that_cannot_be_created_does_not_end_the_scan() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(&server, json!([])).await;
        Mock::given(method("GET"))
            .and(path(PROJECT_PROPERTIES))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"keys": [{"key": "app"}]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{PROJECT_PROPERTIES}/app")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"key": "app", "value": 1})),
            )
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        // A file where the project directory belongs stands in for a name the system refuses.
        std::fs::write(dir.path().join("TEST"), b"in the way").unwrap();

        let paths = download_with_project_properties(&server, dir.path(), true).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[test]
    fn project_keys_cannot_escape_the_url_or_the_output_directory() {
        for key in ["", "A/B", "..", "A B", "A?x=1", "A\\B"] {
            assert!(!super::is_path_safe_key(key), "{key:?}");
        }
        for key in ["TEST", "MY_PROJECT", "AB1", "TEST-1"] {
            assert!(super::is_path_safe_key(key), "{key:?}");
        }
    }

    #[test]
    fn attachment_names_keep_the_leading_dot_of_a_dotfile() {
        assert_eq!(super::attachment_file_name("12", ".env"), "12-.env");
        assert_eq!(super::attachment_file_name("12", "..env"), "12-env");
        assert_eq!(super::attachment_file_name("12", "name. "), "12-name");
        let selection = crate::path_selection::PathSelection {
            include_extensions: vec!["env".into()],
            ..Default::default()
        };
        assert!(selection.matches(&super::attachment_file_name("12", ".env")));
    }

    #[tokio::test]
    async fn a_project_property_that_json_escapes_is_also_exported_unescaped() {
        let server = MockServer::start().await;
        mount_issue_with_attachments(&server, json!([])).await;
        Mock::given(method("GET"))
            .and(path(PROJECT_PROPERTIES))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keys": [{"key": "app.gcp"}, {"key": "app.plain"}]
            })))
            .mount(&server)
            .await;
        let document = r#"{"type": "service_account", "client_email": "svc@example.test"}"#;
        Mock::given(method("GET"))
            .and(path(format!("{PROJECT_PROPERTIES}/app.gcp")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"key": "app.gcp", "value": document})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{PROJECT_PROPERTIES}/app.plain")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"key": "app.plain", "value": "nothing to escape"})),
            )
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_project_properties(&server, dir.path(), true).unwrap();

        let json_file = dir.path().join("TEST").join("project-properties.json");
        let text_file = dir.path().join("TEST").join("project-properties.txt");
        assert!(std::fs::read_to_string(&json_file).unwrap().contains(r#"\"service_account\""#));
        assert_eq!(std::fs::read_to_string(&text_file).unwrap(), format!("{document}\n"));
        assert!(paths.contains(&text_file));
    }

    #[test]
    fn long_attachment_names_keep_their_extension() {
        let name = super::attachment_file_name("7", &format!("{}.pdf", "a".repeat(300)));

        assert!(name.starts_with("7-"));
        assert!(name.ends_with(".pdf"));
        assert!(name.len() < 150);
        assert_eq!(super::attachment_file_name("7", " ... "), "7-attachment");
        assert_eq!(super::attachment_file_name("7", "a\u{202e}b.txt"), "7-a_b.txt");
    }

    #[test]
    fn flatten_adf_fields_converts_every_rich_text_field() {
        let doc = |text: &str| {
            json!({"type": "doc", "version": 1, "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": text}]}
            ]})
        };
        let mut issue = json!({"fields": {
            "environment": doc("env-secret"),
            "customfield_1": doc("custom-secret"),
            "worklog": {"worklogs": [{"comment": doc("worklog-secret")}]},
            "customfield_2": {"type": "doc"},
            "customfield_3": {"nested": ["keep", 42, true]},
            "customfield_4": {"type": "doc", "content": [{"type": "paragraph", "content": [
                {"type": "text", "text": "AKIA", "marks": [{"type": "strong"}]},
                {"type": "text", "text": "IOSFODNN7EXAMPLE"}
            ]}]}
        }});

        flatten_adf_fields(&mut issue);

        assert_eq!(issue["fields"]["environment"], "env-secret");
        assert_eq!(issue["fields"]["customfield_1"], "custom-secret");
        assert_eq!(issue["fields"]["worklog"]["worklogs"][0]["comment"], "worklog-secret");
        assert_eq!(issue["fields"]["customfield_2"], json!({"type": "doc"}));
        assert_eq!(issue["fields"]["customfield_3"], json!({"nested": ["keep", 42, true]}));
        assert_eq!(issue["fields"]["customfield_4"], "AKIAIOSFODNN7EXAMPLE");
    }

    #[tokio::test]
    async fn key_walk_terminates_when_server_only_returns_moved_issues() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(r"^/rest/api/latest/issue/OLD-\d+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(walked_issue("OTHER-1")))
            .mount(&server)
            .await;

        let issues = with_jira_credentials(|| {
            super::fetch_issues_by_key(&Url::parse(&server.uri()).unwrap(), "OLD", None, 100, false)
        })
        .unwrap();
        assert!(issues.is_empty());
        let requests = server.received_requests().await.unwrap().len();
        assert!(
            requests <= (super::KEY_WALK_MAX_MISSES + super::KEY_WALK_BATCH) as usize,
            "walk should stop after KEY_WALK_MAX_MISSES moved responses, sent {requests} requests"
        );
    }

    #[tokio::test]
    async fn optional_export_budgets_enforce_aggregate_comment_changelog_and_property_limits() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/LIM-1/comment"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt": 0, "total": 10,
                "comments": [{"id": "1", "body": "a"}, {"id": "2", "body": "b"}, {"id": "3", "body": "c"}]
            })))
            .mount(&server)
            .await;
        let err = with_jira_credentials(|| {
            super::fetch_raw_comments_with_limits(
                &Url::parse(&server.uri()).unwrap(),
                "LIM-1",
                false,
                2,
                1024 * 1024,
                None,
            )
        })
        .unwrap_err();
        assert!(err.to_string().contains("aggregate limit"), "{err}");

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/issue/LIM-1/changelog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "values": [{"created": "c1", "items": []}, {"created": "c2", "items": []}],
                "isLast": true, "total": 2
            })))
            .mount(&server)
            .await;
        let err = with_jira_credentials(|| {
            super::fetch_changelog_with_limits(
                &Url::parse(&server.uri()).unwrap(),
                "LIM-1",
                false,
                1,
                1024 * 1024,
                None,
            )
        })
        .unwrap_err();
        assert!(err.to_string().contains("aggregate limit"), "{err}");

        Mock::given(method("GET"))
            .and(path("/rest/api/latest/project/LIM/properties"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keys": [{"key": "a"}, {"key": "b"}]
            })))
            .mount(&server)
            .await;
        let err = with_jira_credentials(|| {
            super::fetch_project_properties_with_limits(
                &Url::parse(&server.uri()).unwrap(),
                "LIM",
                false,
                1,
                1024 * 1024,
                None,
            )
        })
        .unwrap_err();
        assert!(err.to_string().contains("aggregate limit"), "{err}");

        // Attachment scan budget stops aggregate disk consumption across files.
        let budget = super::JiraExportBudget {
            optional_bytes: std::sync::atomic::AtomicU64::new(0),
            attachment_bytes: std::sync::atomic::AtomicU64::new(0),
            max_optional_bytes: 16,
            max_attachment_bytes: 8,
        };
        budget.record_attachment_bytes(5).unwrap();
        assert!(budget.record_attachment_bytes(4).is_err());
    }

    #[tokio::test]
    async fn filesystem_hostile_issue_keys_are_skipped_without_aborting_export() {
        assert!(!super::is_path_safe_key("CON"));
        assert!(!super::is_path_safe_key("nul"));
        assert!(!super::is_path_safe_key("COM1"));
        assert!(!super::is_path_safe_key(&"A".repeat(200)));

        let server = MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        // Place a regular file where BLOCKED-1's directory would go to simulate OS write refusal.
        std::fs::write(dir.path().join("BLOCKED-1"), b"blocker").unwrap();

        let overlong = format!("{}-1", "A".repeat(200));
        mount_search_returning(
            &server,
            json!([
                walked_issue("CON"),
                walked_issue(&overlong),
                walked_issue("BLOCKED-1"),
                walked_issue("GOOD-1")
            ]),
        )
        .await;

        let paths = with_jira_credentials(|| {
            super::download_issues_to_dir_with_options(
                &Url::parse(&server.uri()).unwrap(),
                Some("project = GOOD"),
                10,
                false,
                dir.path(),
                super::JiraFetchOptions::default(),
            )
        })
        .unwrap();

        assert_eq!(paths, vec![dir.path().join("GOOD-1").join("issue.json")]);
    }
}
