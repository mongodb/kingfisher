use anyhow::{Context, Result, anyhow, bail};
use http::header;
use kingfisher_core::url::{Host, Origin, Url, form_urlencoded};
use kingfisher_scanner::validation::{
    http_client::{self, Client},
    limits,
};
use log::warn;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::Duration,
};

/// Number of results requested per page; Confluence caps this at 100.
const CONFLUENCE_PAGE_SIZE: usize = 100;
/// Pages whose version history, or attachments, are fetched at the same time.
const VERSION_FETCH_CONCURRENCY: usize = 8;
/// Redirects followed to reach an attachment; Cloud answers with one to its media service.
const MAX_ATTACHMENT_REDIRECTS: usize = 3;
// Permission filtering can hide individual pages, but an endless stream of fresh empty
// cursors is not progress, even when the caller requests unlimited results.
const MAX_CONSECUTIVE_EMPTY_PAGES: usize = 10;

/// Counts empty pages in a row. Permission filtering can leave a page of a listing empty while
/// later pages still hold content, so a `next` link is followed past a few of them.
#[derive(Default)]
struct EmptyPages(usize);

impl EmptyPages {
    /// Whether the listing should go on to the page after this one.
    fn keep_going(&mut self, page_is_empty: bool) -> bool {
        if !page_is_empty {
            self.0 = 0;
            return true;
        }
        self.0 += 1;
        self.0 < MAX_CONSECUTIVE_EMPTY_PAGES
    }
}
/// Extra content fetched for each page found by the search. Every option is off by default.
#[derive(Debug, Clone, Default)]
pub struct ConfluenceFetchOptions {
    /// Scan earlier versions of each page, which can still hold secrets removed later.
    pub include_versions: bool,
    /// Also list pages in these states, which a CQL search never returns.
    pub statuses: Vec<ConfluenceContentStatus>,
    /// Space keys to list for `statuses`; every space when empty.
    pub spaces: Vec<String>,
    /// Download the file of each attachment the search returns, so its content is scanned.
    pub include_attachments: bool,
    /// Attachments larger than this many bytes are skipped.
    pub max_attachment_bytes: Option<u64>,
    /// Attachments whose extension is on its skip list are not downloaded.
    pub path_selection: crate::path_selection::PathSelection,
    /// Export the rows of each database the search returns (`type = database`); the search
    /// itself returns no cell content. Uses an experimental Confluence Cloud v2 API.
    pub include_databases: bool,
}

/// Page states to list instead of searching for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfluenceContentStatus {
    /// Current pages, listed through the pages API instead of the search index, for spaces the
    /// search returns nothing for.
    Current,
    Archived,
    Trashed,
    /// Unpublished drafts.
    Draft,
}

crate::cli::impl_cli_enum!(ConfluenceContentStatus {
    Current => "current",
    Archived => "archived",
    Trashed => "trashed",
    Draft => "draft",
});

impl ConfluenceContentStatus {
    pub fn as_param(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Archived => "archived",
            Self::Trashed => "trashed",
            Self::Draft => "draft",
        }
    }
}

/// Page returned by [`search_pages`].
#[derive(Debug, Serialize)]
pub struct ConfluencePage {
    pub id: String,
    pub title: String,
    pub body: Option<ConfluenceBody>,
    #[serde(rename = "_links")]
    pub links: ConfluenceLinks,
}

#[derive(Debug, Serialize)]
pub struct ConfluenceLinks {
    pub webui: String,
}

// Keep attachment, routing and version metadata private to the download path.
// Callers can continue to construct ConfluencePage and ConfluenceLinks directly.
#[derive(Debug)]
struct ContentPage {
    id: String,
    title: String,
    body: Option<ConfluenceBody>,
    links: ContentLinks,
    // Read to choose the versions endpoint and to find attachments, but not written, so
    // exported pages keep their shape.
    content_type: Option<String>,
    // Written only when an attachment carries an upload comment, which is free text.
    extensions: Option<ConfluenceExtensions>,
    /// Where the site is opened in a browser, from the search response (`_links.base`).
    browse_base: Option<String>,
}

fn has_no_upload_comment(extensions: &Option<ConfluenceExtensions>) -> bool {
    !extensions
        .as_ref()
        .and_then(|extensions| extensions.comment.as_deref())
        .is_some_and(|comment| !comment.trim().is_empty())
}

fn confluence_body_to_value(body: Option<&ConfluenceBody>) -> Value {
    match body {
        None => Value::Null,
        Some(body) => serde_json::json!({
            "storage": body.storage.as_ref().map(|s| serde_json::json!({ "value": s.value })),
        }),
    }
}

fn confluence_extensions_to_value(ext: &ConfluenceExtensions) -> Value {
    let mut map = serde_json::Map::new();
    if let Some(file_size) = ext.file_size {
        map.insert("fileSize".to_string(), Value::from(file_size));
    }
    if let Some(location) = &ext.location {
        map.insert("location".to_string(), Value::String(location.clone()));
    }
    if let Some(comment) = &ext.comment {
        map.insert("comment".to_string(), Value::String(comment.clone()));
    }
    Value::Object(map)
}

fn content_page_to_value(page: &ContentPage) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("id".to_string(), Value::String(page.id.clone()));
    map.insert("title".to_string(), Value::String(page.title.clone()));
    map.insert("body".to_string(), confluence_body_to_value(page.body.as_ref()));
    map.insert("_links".to_string(), serde_json::json!({ "webui": page.links.webui }));
    if !has_no_upload_comment(&page.extensions)
        && let Some(ext) = &page.extensions
    {
        map.insert("extensions".to_string(), confluence_extensions_to_value(ext));
    }
    Value::Object(map)
}

fn confluence_page_version_to_value(version: &ConfluencePageVersion) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("id".to_string(), Value::String(version.id.clone()));
    map.insert("title".to_string(), Value::String(version.title.clone()));
    map.insert("version".to_string(), Value::from(version.version));
    if let Some(created_at) = &version.created_at {
        map.insert("created_at".to_string(), Value::String(created_at.clone()));
    }
    if let Some(message) = &version.message {
        map.insert("message".to_string(), Value::String(message.clone()));
    }
    map.insert("body".to_string(), confluence_body_to_value(version.body.as_ref()));
    Value::Object(map)
}

#[derive(Debug, Serialize)]
pub struct ConfluenceExtensions {
    #[serde(rename = "fileSize", skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    /// For comments: `footer`, `inline` or `resolved`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// For attachments: the text entered when the file was uploaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ConfluenceBody {
    pub storage: Option<ConfluenceStorage>,
}

impl ConfluenceBody {
    fn storage_value(&self) -> Option<&str> {
        self.storage.as_ref()?.value.as_deref()
    }

    fn from_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            bail!("expected object for ConfluenceBody");
        }
        let storage = match v.get("storage") {
            None | Some(Value::Null) => None,
            Some(s) => Some(ConfluenceStorage::from_value(s)?),
        };
        Ok(Self { storage })
    }
}

#[derive(Debug, Serialize)]
pub struct ConfluenceStorage {
    pub value: Option<String>,
}

impl ConfluenceStorage {
    fn from_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            bail!("expected object for ConfluenceStorage");
        }
        Ok(Self { value: crate::util::json_val::str_opt(v, "value") })
    }
}

impl ConfluenceExtensions {
    fn from_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            bail!("expected object for ConfluenceExtensions");
        }
        Ok(Self {
            file_size: crate::util::json_val::u64_opt(v, "fileSize"),
            location: crate::util::json_val::str_opt(v, "location"),
            comment: crate::util::json_val::str_opt(v, "comment"),
        })
    }
}

impl ConfluenceLinks {
    fn from_value(v: &Value) -> Result<Self> {
        Ok(Self { webui: crate::util::json_val::str_req(v, "webui")? })
    }
}

impl ConfluencePage {
    fn from_value(v: &Value) -> Result<Self> {
        let links = ConfluenceLinks::from_value(
            v.get("_links").ok_or_else(|| anyhow!("missing field `_links`"))?,
        )?;
        let body = match v.get("body") {
            None | Some(Value::Null) => None,
            Some(b) => Some(ConfluenceBody::from_value(b)?),
        };
        Ok(Self {
            id: crate::util::json_val::str_req(v, "id")?,
            title: crate::util::json_val::str_req(v, "title")?,
            body,
            links,
        })
    }
}

impl<'de> Deserialize<'de> for ConfluencePage {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for ConfluenceLinks {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for ConfluenceExtensions {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for ConfluenceBody {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for ConfluenceStorage {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug)]
struct ContentLinks {
    webui: String,
    download: Option<String>,
}

impl ContentPage {
    fn from_value(v: &Value) -> Result<Self> {
        let links_val = v.get("_links").ok_or_else(|| anyhow!("missing field `_links`"))?;
        let links = ContentLinks {
            webui: crate::util::json_val::str_req(links_val, "webui")?,
            download: crate::util::json_val::str_opt(links_val, "download"),
        };
        let body = match v.get("body") {
            None | Some(Value::Null) => None,
            Some(b) => Some(ConfluenceBody::from_value(b)?),
        };
        let extensions = match v.get("extensions") {
            None | Some(Value::Null) => None,
            Some(e) => Some(ConfluenceExtensions::from_value(e)?),
        };
        Ok(Self {
            id: crate::util::json_val::str_req(v, "id")?,
            title: crate::util::json_val::str_req(v, "title")?,
            body,
            links,
            content_type: crate::util::json_val::str_opt(v, "type"),
            extensions,
            browse_base: None,
        })
    }
}

#[derive(Debug, Default)]
struct ConfluenceResultLinks {
    next: Option<String>,
    /// The address of the site in a browser, which differs from the API address when the
    /// request went through the Atlassian API gateway.
    base: Option<String>,
}

impl ConfluenceResultLinks {
    fn from_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            bail!("expected object for `_links`");
        }
        Ok(Self {
            next: crate::util::json_val::str_opt(v, "next"),
            base: crate::util::json_val::str_opt(v, "base"),
        })
    }

    fn from_opt_field(v: &Value) -> Result<Self> {
        match v.get("_links") {
            None | Some(Value::Null) => Ok(Self::default()),
            Some(l) => Self::from_value(l),
        }
    }
}

fn parse_search_response(v: &Value) -> Result<(Vec<ContentPage>, ConfluenceResultLinks)> {
    let results_arr =
        v.get("results").and_then(Value::as_array).ok_or_else(|| anyhow!("missing `results`"))?;
    let links = ConfluenceResultLinks::from_value(
        v.get("_links").ok_or_else(|| anyhow!("missing `_links`"))?,
    )?;
    let mut results = Vec::with_capacity(results_arr.len());
    for item in results_arr {
        results.push(ContentPage::from_value(item)?);
    }
    Ok((results, links))
}

/// The browser address of the site, when the server reports a usable one. It is only used to
/// build links to show, never to send requests to.
fn browsable_base(base: Option<&str>) -> Option<String> {
    let url = Url::parse(base?).ok()?;
    let usable = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.query().is_none()
        && url.fragment().is_none();
    usable.then(|| url.as_str().trim_end_matches('/').to_owned())
}

fn with_browse_base(pages: Vec<ContentPage>, base: Option<&str>) -> Vec<ContentPage> {
    let base = browsable_base(base);
    pages
        .into_iter()
        .map(|mut page| {
            page.browse_base = base.clone();
            page
        })
        .collect()
}

#[derive(Debug)]
struct ConfluenceVersionEntry {
    number: u64,
    created_at: Option<String>,
    /// The note the editor left with this version, which is free text.
    message: Option<String>,
    // Versions of a page or blog post carry `page`; versions of a comment carry `comment`.
    page: Option<ConfluenceVersionPage>,
    comment: Option<ConfluenceVersionPage>,
}

#[derive(Debug)]
struct ConfluenceVersionPage {
    title: Option<String>,
    body: Option<ConfluenceBody>,
}

impl ConfluenceVersionPage {
    fn from_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            bail!("expected object for ConfluenceVersionPage");
        }
        let body = match v.get("body") {
            None | Some(Value::Null) => None,
            Some(b) => Some(ConfluenceBody::from_value(b)?),
        };
        Ok(Self { title: crate::util::json_val::str_opt(v, "title"), body })
    }
}

fn parse_versions_response(
    v: &Value,
) -> Result<(Vec<ConfluenceVersionEntry>, ConfluenceResultLinks)> {
    let results_arr =
        v.get("results").and_then(Value::as_array).ok_or_else(|| anyhow!("missing `results`"))?;
    let links = ConfluenceResultLinks::from_opt_field(v)?;
    let mut results = Vec::with_capacity(results_arr.len());
    for item in results_arr {
        let number = crate::util::json_val::u64_opt(item, "number")
            .ok_or_else(|| anyhow!("missing `number`"))?;
        let page = match item.get("page") {
            None | Some(Value::Null) => None,
            Some(p) => Some(ConfluenceVersionPage::from_value(p)?),
        };
        let comment = match item.get("comment") {
            None | Some(Value::Null) => None,
            Some(c) => Some(ConfluenceVersionPage::from_value(c)?),
        };
        results.push(ConfluenceVersionEntry {
            number,
            created_at: crate::util::json_val::str_opt(item, "createdAt"),
            message: crate::util::json_val::str_opt(item, "message"),
            page,
            comment,
        });
    }
    Ok((results, links))
}

/// One earlier version of a page, as written to disk for scanning.
#[derive(Debug, Serialize)]
pub struct ConfluencePageVersion {
    pub id: String,
    pub title: String,
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub body: Option<ConfluenceBody>,
}

/// Adds Confluence Cloud's `/wiki` context path, which Server/Data Center does
/// not use. Without it Cloud answers `404 No endpoint GET
/// /rest/api/content/search`. Only a root path is rewritten, so a deliberate
/// context path is left alone.
fn normalize_confluence_base(confluence_url: &Url) -> Url {
    if let Some((context, _)) = confluence_url.path().split_once("/rest/api") {
        let mut site = confluence_url.clone();
        site.set_path(context);
        site.set_query(None);
        return site;
    }
    let is_cloud = confluence_url.host_str().is_some_and(|host| host.ends_with(".atlassian.net"));
    let path_is_root = matches!(confluence_url.path(), "" | "/");
    if !is_cloud || !path_is_root {
        return confluence_url.clone();
    }

    let mut url = confluence_url.clone();
    url.set_path("/wiki");
    url
}

/// Re-anchors the pagination state from `_links.next` onto our own API URL.
/// Cloud returns `next` without the `/wiki` prefix, so resolving it against the
/// site URL would drop that segment.
fn next_page_url(api_url: &Url, next: &str, cql: &str, limit: usize) -> Option<Url> {
    let query = next.split_once('?').map(|(_, query)| query)?;

    let mut url = api_url.clone();
    url.set_query(Some(query));

    let present: HashSet<String> = url.query_pairs().map(|(key, _)| key.into_owned()).collect();

    // A `next` without pagination state would re-request the first page forever.
    if !present.contains("cursor") && !present.contains("start") {
        return None;
    }

    // `next` does not always echo every parameter back; dropping
    // `expand=body.storage` would blank page bodies and hide secrets.
    {
        let mut pairs = url.query_pairs_mut();
        if !present.contains("cql") {
            pairs.append_pair("cql", cql);
        }
        if !present.contains("limit") {
            pairs.append_pair("limit", &limit.to_string());
        }
        if !present.contains("expand") {
            pairs.append_pair("expand", "body.storage");
        }
    }

    Some(url)
}

struct ConfluenceAuth {
    user: Option<String>,
    token: String,
}

impl ConfluenceAuth {
    fn from_env() -> Result<Self> {
        let token = std::env::var("KF_CONFLUENCE_TOKEN")
            .context("KF_CONFLUENCE_TOKEN environment variable must be set")?;
        let user = std::env::var("KF_CONFLUENCE_USER").ok();
        if let Some(ref u) = user
            && !u.contains('@')
        {
            bail!("KF_CONFLUENCE_USER must be an email address");
        }
        Ok(Self { user, token })
    }

    fn apply(&self, request: http_client::RequestBuilder) -> http_client::RequestBuilder {
        match &self.user {
            Some(user) => request.basic_auth(user, Some(&self.token)),
            None => request.bearer_auth(&self.token),
        }
    }
}

fn build_client(ignore_certs: bool) -> Result<Client> {
    let mut builder = Client::builder()
        .redirect(http_client::redirect::Policy::none())
        .danger_accept_invalid_certs(ignore_certs);
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().no_timeouts {
        builder = builder.timeout(Duration::from_secs(30));
    }
    builder.build().context("Failed to build HTTP client")
}

#[derive(Debug)]
struct ConfluenceRedirectDnsResolver {
    allowed_origin_host: Option<String>,
    allow_loopback: bool,
}

impl http_client::DnsResolver for ConfluenceRedirectDnsResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> std::result::Result<Vec<std::net::SocketAddr>, Box<dyn std::error::Error + Send + Sync>>
    {
        use std::net::ToSocketAddrs;
        let is_configured_origin = self
            .allowed_origin_host
            .as_deref()
            .is_some_and(|allowed| allowed.eq_ignore_ascii_case(host));
        let addrs: Vec<std::net::SocketAddr> = (host, port).to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Confluence download host '{host}' resolved to no addresses"),
            )));
        }
        if !is_configured_origin {
            for addr in &addrs {
                if !kingfisher_scanner::validation::http_validation::is_ssrf_safe_ip(&addr.ip())
                    && !(self.allow_loopback && addr.ip().is_loopback())
                {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "Confluence attachment redirect targets blocked non-public IP address {}",
                            addr.ip()
                        ),
                    )));
                }
            }
        }
        Ok(addrs)
    }
}

/// Like `build_client`, but a file may take as long as it keeps arriving: the timeout applies to
/// each read, not to the whole download, which a large attachment would exceed. Cross-origin
/// redirects resolve through an SSRF-checking DNS resolver to prevent DNS-rebinding TOCTOU.
fn build_download_client(ignore_certs: bool, origin_url: &Url) -> Result<Client> {
    let resolver = ConfluenceRedirectDnsResolver {
        allowed_origin_host: origin_url.host_str().map(str::to_owned),
        allow_loopback: origin_is_loopback(&origin_url.origin()),
    };
    let mut builder = Client::builder()
        .redirect(http_client::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(resolver))
        .danger_accept_invalid_certs(ignore_certs);
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().no_timeouts {
        builder =
            builder.connect_timeout(Duration::from_secs(30)).read_timeout(Duration::from_secs(30));
    }
    builder.build().context("Failed to build HTTP client")
}

const CONFLUENCE_CONNECTION_ERROR: &str = "Failed to send Confluence request";

fn confluence_get_bytes(client: &Client, auth: &ConfluenceAuth, url: Url) -> Result<Vec<u8>> {
    crate::util::AtlassianRetries::default().get(
        || auth.apply(client.get(url.clone())),
        CONFLUENCE_CONNECTION_ERROR,
        |response| {
            let status = response.status();
            // Both the Location header and an error page can echo sensitive query parameters.
            if status.is_redirection() {
                bail!(
                    "Confluence API request returned {status} redirect. Check KF_CONFLUENCE_TOKEN and KF_CONFLUENCE_USER"
                );
            }
            anyhow::ensure!(
                status.is_success(),
                "Confluence API request failed with status {status}"
            );
            // Retry an interrupted read, but never retry malformed JSON.
            crate::util::read_response_bytes(response)
                .context("Failed to read Confluence response body")
        },
    )
}

#[inline(never)]
fn confluence_get_value(client: &Client, auth: &ConfluenceAuth, url: Url) -> Result<Value> {
    let bytes = confluence_get_bytes(client, auth, url)?;
    crate::util::json_val::parse_slice(&bytes).context("Failed to parse Confluence response")
}

pub fn search_pages(
    confluence_url: Url,
    cql: &str,
    max_results: usize,
    ignore_certs: bool,
) -> Result<Vec<ConfluencePage>> {
    let pages = search_content(confluence_url, cql, max_results, ignore_certs)?;
    Ok(pages
        .into_iter()
        .map(|page| ConfluencePage {
            id: page.id,
            title: page.title,
            body: page.body,
            links: ConfluenceLinks { webui: page.links.webui },
        })
        .collect())
}

fn search_content(
    confluence_url: Url,
    cql: &str,
    max_results: usize,
    ignore_certs: bool,
) -> Result<Vec<ContentPage>> {
    let auth = ConfluenceAuth::from_env()?;
    let client = build_client(ignore_certs)?;

    let site_url = normalize_confluence_base(&confluence_url);
    let base = site_url.as_str().trim_end_matches('/');
    let api_url = Url::parse(&format!("{}/rest/api/content/search", base))?;
    let limit =
        if kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results {
            CONFLUENCE_PAGE_SIZE
        } else {
            std::cmp::min(CONFLUENCE_PAGE_SIZE, max_results)
        };

    let mut pages = Vec::new();
    let mut visited = HashSet::new();
    let mut consecutive_empty_pages = 0;

    // Cloud dropped offset pagination here in 2020; following `_links.next`
    // works for both deployments.
    let mut next_url = if !kingfisher_scanner::validation::limits::NetworkLimits::current()
        .unlimited_results
        && max_results == 0
    {
        None
    } else {
        let mut url = api_url.clone();
        url.query_pairs_mut()
            .append_pair("cql", cql)
            .append_pair("limit", &limit.to_string())
            .append_pair("expand", "body.storage");
        Some(url)
    };

    while let Some(url) = next_url.take() {
        anyhow::ensure!(
            visited.insert(url.as_str().to_owned()),
            "Confluence API repeated a pagination link"
        );
        let raw = confluence_get_value(&client, &auth, url)?;
        let (body_results, body_links) =
            parse_search_response(&raw).context("Failed to parse Confluence response")?;
        let results = with_browse_base(body_results, body_links.base.as_deref());
        if results.is_empty() {
            consecutive_empty_pages += 1;
        } else {
            consecutive_empty_pages = 0;
        }
        for p in results {
            pages.push(p);
            if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
                && pages.len() >= max_results
            {
                break;
            }
        }

        // Permission-filtered pages can be empty even when later pages have content.
        if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
            && pages.len() >= max_results
        {
            break;
        }

        next_url =
            body_links.next.as_deref().and_then(|next| next_page_url(&api_url, next, cql, limit));
        if next_url.is_some() && consecutive_empty_pages >= MAX_CONSECUTIVE_EMPTY_PAGES {
            log::warn!(
                "Confluence API returned too many consecutive empty pages without progress; returning partial results, which may omit permission-filtered content collected_pages={}",
                pages.len()
            );
            break;
        }
    }
    Ok(pages)
}

/// Re-anchors a versions `next` link onto our own URL so it cannot redirect requests elsewhere.
fn versions_next_url(first: &Url, next: &str) -> Option<Url> {
    let query = next.split_once('?').map(|(_, query)| query)?;
    let mut url = first.clone();
    url.set_query(Some(query));
    if !url.query_pairs().any(|(key, _)| key == "cursor") {
        return None;
    }
    // Without the body format the versions come back without their content.
    if !url.query_pairs().any(|(key, _)| key == "body-format") {
        url.query_pairs_mut().append_pair("body-format", "storage");
    }
    Some(url)
}

/// Content whose earlier versions are fetched.
struct VersionTarget {
    index: usize,
    /// v2 API collection: `pages`, `blogposts`, `footer-comments` or `inline-comments`.
    collection: &'static str,
    id: String,
    /// Where the site is opened in a browser, for the link to a page version.
    link_base: String,
    /// Set for comments, whose versions have no URL of their own.
    comment_link: Option<String>,
}

/// The v2 collection holding a comment's versions, from where the comment was left.
fn comment_collection(extensions: Option<&ConfluenceExtensions>) -> Option<&'static str> {
    match extensions?.location.as_deref()? {
        "footer" => Some("footer-comments"),
        "inline" | "resolved" => Some("inline-comments"),
        _ => None,
    }
}

/// Earlier versions of a page, blog post or comment with their bodies, through the Cloud v2 API.
/// `collection` is `pages`, `blogposts`, `footer-comments` or `inline-comments`. The body of the
/// current version (the highest number) is left out because the search already returned it, but
/// its edit note is kept, as the search result carries no note.
fn fetch_page_versions(
    client: &Client,
    auth: &ConfluenceAuth,
    site_url: &Url,
    collection: &str,
    page_id: &str,
) -> Result<Vec<ConfluencePageVersion>> {
    let mut first = site_url.clone();
    first
        .path_segments_mut()
        .map_err(|_| anyhow::anyhow!("Confluence URL cannot be used as an API base"))?
        .pop_if_empty()
        .extend(["api", "v2", collection, page_id, "versions"]);
    first
        .query_pairs_mut()
        .append_pair("body-format", "storage")
        .append_pair("limit", &CONFLUENCE_PAGE_SIZE.to_string());

    let mut entries = Vec::new();
    let mut visited = HashSet::new();
    let mut empty = EmptyPages::default();
    let mut next_url = Some(first.clone());
    while let Some(url) = next_url.take() {
        anyhow::ensure!(
            visited.insert(url.as_str().to_owned()),
            "Confluence API repeated a pagination link"
        );
        let raw = confluence_get_value(client, auth, url).with_context(|| {
            format!(
                "Failed to fetch the versions of content {page_id}; --include-versions uses the Confluence Cloud v2 API"
            )
        })?;
        let (results, links) = parse_versions_response(&raw).with_context(|| {
            format!(
                "Failed to fetch the versions of content {page_id}; --include-versions uses the Confluence Cloud v2 API"
            )
        })?;
        let keep_going = empty.keep_going(results.is_empty());
        entries.extend(results);
        if keep_going {
            next_url = links.next.as_deref().and_then(|next| versions_next_url(&first, next));
        }
    }

    let current = entries.iter().map(|entry| entry.number).max();
    Ok(entries
        .into_iter()
        .filter_map(|entry| {
            let is_current = Some(entry.number) == current;
            let message = entry.message.filter(|message| !message.trim().is_empty());
            if is_current && message.is_none() {
                return None;
            }
            let (title, body) = match entry.page.or(entry.comment) {
                Some(page) => (page.title.unwrap_or_default(), page.body),
                None => (String::new(), None),
            };
            Some(ConfluencePageVersion {
                id: page_id.to_owned(),
                title,
                message,
                version: entry.number,
                created_at: entry.created_at,
                body: if is_current { None } else { body },
            })
        })
        .collect())
}

/// Re-anchors a listing `next` link onto our own URL so it cannot redirect requests elsewhere.
/// A `next` link can carry only the cursor or offset, so the body format, status and scope of
/// the first request are put back when it leaves them out.
fn list_next_url(first: &Url, next: &str) -> Option<Url> {
    let query = next.split_once('?').map(|(_, query)| query)?;
    let mut url = first.clone();
    url.set_query(Some(query));
    // A `next` without pagination state would re-request the first page forever.
    if !url.query_pairs().any(|(key, _)| key == "start" || key == "cursor") {
        return None;
    }
    let present: HashSet<String> = url.query_pairs().map(|(key, _)| key.into_owned()).collect();
    let missing: Vec<(String, String)> = first
        .query_pairs()
        .filter(|(key, _)| !matches!(key.as_ref(), "start" | "cursor") && !present.contains(&**key))
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut().extend_pairs(missing);
    Some(url)
}

/// Lists pages and blog posts in the given states with their bodies, through the content
/// listing API. A CQL search only returns current content, so archived, trashed and draft
/// content is found this way. Current content is listed through the v2 pages API, which does
/// not depend on the search index.
fn list_pages_by_status(
    confluence_url: &Url,
    statuses: &[ConfluenceContentStatus],
    spaces: &[String],
    max_results: usize,
    ignore_certs: bool,
    include_attachments: bool,
) -> Result<Vec<ContentPage>> {
    let unlimited =
        kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results;
    if !unlimited && max_results == 0 {
        return Ok(Vec::new());
    }
    let auth = ConfluenceAuth::from_env()?;
    let client = build_client(ignore_certs)?;
    let site_url = normalize_confluence_base(confluence_url);
    let api_url =
        Url::parse(&format!("{}/rest/api/content", site_url.as_str().trim_end_matches('/')))?;
    let limit =
        if unlimited { CONFLUENCE_PAGE_SIZE } else { CONFLUENCE_PAGE_SIZE.min(max_results) };

    let listed_statuses: Vec<ConfluenceContentStatus> =
        statuses.iter().copied().filter(|s| *s != ConfluenceContentStatus::Current).collect();
    // Without a status the listing API would return current content, so it is skipped.
    let space_filters: Vec<Option<&str>> = if listed_statuses.is_empty() {
        Vec::new()
    } else if spaces.is_empty() {
        vec![None]
    } else {
        spaces.iter().map(|space| Some(space.as_str())).collect()
    };
    let mut pages = Vec::new();
    for space in space_filters {
        for content_type in ["page", "blogpost"] {
            let mut first = api_url.clone();
            {
                let mut query = first.query_pairs_mut();
                query.append_pair("type", content_type);
                for status in &listed_statuses {
                    query.append_pair("status", status.as_param());
                }
                if let Some(space) = space {
                    query.append_pair("spaceKey", space);
                }
                query
                    .append_pair("limit", &limit.to_string())
                    .append_pair("expand", "body.storage");
            }
            let mut visited = HashSet::new();
            let mut empty = EmptyPages::default();
            let mut next_url = Some(first.clone());
            while let Some(url) = next_url.take() {
                if !unlimited && pages.len() >= max_results {
                    break;
                }
                anyhow::ensure!(
                    visited.insert(url.as_str().to_owned()),
                    "Confluence API repeated a pagination link"
                );
                let raw = confluence_get_value(&client, &auth, url)?;
                let (results, links) =
                    parse_search_response(&raw).context("Failed to parse Confluence response")?;
                let keep_going = empty.keep_going(results.is_empty());
                pages.extend(with_browse_base(results, links.base.as_deref()));
                if keep_going {
                    next_url = links.next.as_deref().and_then(|next| list_next_url(&first, next));
                }
            }
        }
    }
    if !unlimited {
        pages.truncate(max_results);
    }
    if statuses.contains(&ConfluenceContentStatus::Current) {
        // The limit covers the pages of every status together.
        let max = (!unlimited).then(|| max_results.saturating_sub(pages.len()));
        if max != Some(0) {
            pages.extend(list_current_pages(
                &client,
                &auth,
                &site_url,
                spaces,
                max,
                include_attachments,
            )?);
        }
    }
    Ok(pages)
}

/// The id of a space, which the v2 API needs instead of its key.
fn space_id(
    client: &Client,
    auth: &ConfluenceAuth,
    site_url: &Url,
    key: &str,
) -> Result<Option<String>> {
    let mut url = site_url.clone();
    url.path_segments_mut()
        .map_err(|_| anyhow::anyhow!("Confluence URL cannot be used as an API base"))?
        .pop_if_empty()
        .extend(["api", "v2", "spaces"]);
    url.query_pairs_mut().append_pair("keys", key).append_pair("limit", "1");
    let body = confluence_get_value(client, auth, url)?;
    Ok(crate::util::json_val::arr(&body, "results")
        .first()
        .and_then(|space| crate::util::json_val::str_opt(space, "id")))
}

/// Every item of a paginated v2 list, with the browser address the server reports for the site.
#[inline(never)]
fn fetch_v2_list_values(
    client: &Client,
    auth: &ConfluenceAuth,
    first: Url,
    max_items: Option<usize>,
) -> Result<(Vec<Value>, Option<String>)> {
    let mut items = Vec::new();
    let mut base = None;
    let mut visited = HashSet::new();
    let mut empty = EmptyPages::default();
    let mut next_url = Some(first.clone());
    while let Some(url) = next_url.take() {
        if max_items.is_some_and(|max| items.len() >= max) {
            break;
        }
        anyhow::ensure!(
            visited.insert(url.as_str().to_owned()),
            "Confluence API repeated a pagination link"
        );
        let mut body = confluence_get_value(client, auth, url)?;
        let links = ConfluenceResultLinks::from_opt_field(&body)
            .context("Failed to parse Confluence response")?;
        let results = match body.get_mut("results").map(Value::take) {
            Some(Value::Array(arr)) => arr,
            _ => bail!("Failed to parse Confluence response: missing `results`"),
        };
        let keep_going = empty.keep_going(results.is_empty());
        base = base.or(links.base);
        items.extend(results);
        if keep_going {
            next_url = links.next.as_deref().and_then(|next| list_next_url(&first, next));
        }
    }
    if let Some(max) = max_items {
        items.truncate(max);
    }
    Ok((items, base))
}

/// An attachment as the v2 API lists it.
#[derive(Debug)]
struct ConfluenceV2Attachment {
    id: String,
    title: String,
    file_size: Option<u64>,
    comment: Option<String>,
    webui_link: Option<String>,
    download_link: Option<String>,
}

impl ConfluenceV2Attachment {
    fn from_value(v: &Value) -> Result<Self> {
        Ok(Self {
            id: crate::util::json_val::str_req(v, "id")?,
            title: crate::util::json_val::str_req(v, "title")?,
            file_size: crate::util::json_val::u64_opt(v, "fileSize"),
            comment: crate::util::json_val::str_opt(v, "comment"),
            webui_link: crate::util::json_val::str_opt(v, "webuiLink"),
            download_link: crate::util::json_val::str_opt(v, "downloadLink"),
        })
    }
    /// The same shape a search returns for an attachment, so one path downloads both.
    fn into_page(self, page_id: &str, browse_base: Option<String>) -> ContentPage {
        ContentPage {
            id: self.id,
            title: self.title,
            body: None,
            links: ContentLinks {
                webui: self.webui_link.unwrap_or_else(|| {
                    format!("/pages/viewpageattachments.action?pageId={page_id}")
                }),
                download: self.download_link,
            },
            content_type: Some("attachment".to_owned()),
            extensions: Some(ConfluenceExtensions {
                file_size: self.file_size,
                location: None,
                comment: self.comment,
            }),
            browse_base,
        }
    }
}

/// Lists the current pages and blog posts, and with `include_attachments` their attachments,
/// through the v2 API. A CQL search relies on a search index that can lag or miss a space, while
/// this listing does not.
fn list_current_pages(
    client: &Client,
    auth: &ConfluenceAuth,
    site_url: &Url,
    spaces: &[String],
    max_results: Option<usize>,
    include_attachments: bool,
) -> Result<Vec<ContentPage>> {
    // Each entry is the path below `api/v2` that holds `pages` and `blogposts`.
    let mut scopes: Vec<Vec<String>> = Vec::new();
    if spaces.is_empty() {
        scopes.push(Vec::new());
    }
    for key in spaces {
        match space_id(client, auth, site_url, key)? {
            Some(id) => scopes.push(vec!["spaces".to_owned(), id]),
            None => warn!("Confluence space {key:?} was not found, so its pages are not listed"),
        }
    }

    let mut listed: Vec<(ContentPage, &'static str)> = Vec::new();
    for scope in &scopes {
        for collection in ["pages", "blogposts"] {
            let mut first = site_url.clone();
            first
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("Confluence URL cannot be used as an API base"))?
                .pop_if_empty()
                .extend(["api", "v2"])
                .extend(scope.iter().map(String::as_str))
                .push(collection);
            first
                .query_pairs_mut()
                .append_pair("status", "current")
                .append_pair("body-format", "storage")
                .append_pair("limit", &CONFLUENCE_PAGE_SIZE.to_string());
            let remaining = max_results.map(|max| max.saturating_sub(listed.len()));
            let (raw_pages, base) = fetch_v2_list_values(client, auth, first, remaining)
                .with_context(|| {
                    format!(
                        "Failed to list the current {collection}; --status current uses the \
                         Confluence Cloud v2 API"
                    )
                })?;
            let pages: Vec<ContentPage> = raw_pages
                .iter()
                .map(ContentPage::from_value)
                .collect::<Result<Vec<_>>>()
                .with_context(|| {
                    format!(
                        "Failed to list the current {collection}; --status current uses the \
                         Confluence Cloud v2 API"
                    )
                })?;
            let base = browsable_base(base.as_deref());
            listed.extend(pages.into_iter().map(|mut page| {
                page.browse_base = base.clone();
                // The v2 API leaves `type` out, and the version history needs it.
                page.content_type.get_or_insert_with(|| {
                    if collection == "blogposts" { "blogpost" } else { "page" }.to_owned()
                });
                (page, collection)
            }));
        }
    }

    let mut result = Vec::new();
    let mut attachments = Vec::new();
    if include_attachments {
        let items: Vec<_> = listed
            .iter()
            .map(|(page, collection)| (page.id.clone(), *collection, page.browse_base.clone()))
            .collect();
        limits::try_run_bounded_ordered_sync(
            items.into_iter(),
            VERSION_FETCH_CONCURRENCY,
            |(id, collection, base)| {
                let mut url = site_url.clone();
                let built = url.path_segments_mut().map(|mut segments| {
                    segments.pop_if_empty().extend([
                        "api",
                        "v2",
                        collection,
                        id.as_str(),
                        "attachments",
                    ]);
                });
                let fetched = match built {
                    Ok(()) => {
                        url.query_pairs_mut()
                            .append_pair("limit", &CONFLUENCE_PAGE_SIZE.to_string());
                        match fetch_v2_list_values(client, auth, url, None) {
                            Ok((raw, base)) => raw
                                .iter()
                                .map(ConfluenceV2Attachment::from_value)
                                .collect::<Result<Vec<_>>>()
                                .map(|items| (items, base)),
                            Err(err) => Err(err),
                        }
                    }
                    Err(()) => Err(anyhow::anyhow!("Confluence URL cannot be used as an API base")),
                };
                (id, base, fetched)
            },
            |(page_id, base, fetched)| {
                match fetched {
                    Ok((items, _)) => attachments.extend(
                        items.into_iter().map(|item| item.into_page(&page_id, base.clone())),
                    ),
                    // One page whose attachments cannot be listed must not hide the others.
                    Err(error) => {
                        warn!("Skipping the attachments of Confluence page {page_id}: {error:#}")
                    }
                }
                Ok::<(), anyhow::Error>(())
            },
        )?;
    }
    result.extend(listed.into_iter().map(|(page, _)| page));
    result.extend(attachments);
    Ok(result)
}

/// Index of the `>` that ends the tag starting `tag`, ignoring any inside quoted attributes.
fn tag_end(tag: &str) -> usize {
    let mut quote = None;
    for (index, ch) in tag.char_indices().skip(1) {
        match (quote, ch) {
            (None, '>') => return index,
            (None, '"' | '\'') => quote = Some(ch),
            (Some(open), c) if c == open => quote = None,
            _ => {}
        }
    }
    tag.len()
}

/// Tags that end a line of text; Confluence macros and their parameters count as blocks.
fn is_block_tag(tag: &str) -> bool {
    let name = tag.trim_start_matches('/');
    let name = name.split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or("");
    let name = name.to_ascii_lowercase();
    name.starts_with("ac:")
        || name.starts_with("ri:")
        || matches!(
            name.as_str(),
            "p" | "br"
                | "div"
                | "li"
                | "ul"
                | "ol"
                | "tr"
                | "td"
                | "th"
                | "table"
                | "pre"
                | "blockquote"
                | "hr"
        )
        || (name.len() == 2 && name.starts_with('h') && name.as_bytes()[1].is_ascii_digit())
}

fn decode_entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        _ => {
            let digits = name.strip_prefix('#')?;
            let code = match digits.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => digits.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

/// Appends `text` with its character references decoded; unknown ones are kept as written.
fn push_decoded(out: &mut String, text: &str) {
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        // Only the first nine bytes can hold an entity name and its `;`, so a long run of bare
        // ampersands is not rescanned to the end of the text each time.
        let decoded = rest.as_bytes()[1..]
            .iter()
            .take(9)
            .position(|&byte| byte == b';')
            .and_then(|semi| decode_entity(&rest[1..=semi]).map(|ch| (ch, semi + 2)));
        match decoded {
            Some((ch, len)) => {
                out.push(ch);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
}

/// Plain text of a Confluence storage-format body: tags and comments dropped, CDATA kept as
/// written and character references decoded, with a line break after block elements.
fn storage_to_text(storage: &str) -> String {
    let mut out = String::with_capacity(storage.len() / 2);
    let mut rest = storage;
    while let Some(start) = rest.find('<') {
        push_decoded(&mut out, &rest[..start]);
        rest = &rest[start..];
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            let end = cdata.find("]]>").unwrap_or(cdata.len());
            out.push_str(&cdata[..end]);
            rest = cdata.get(end + 3..).unwrap_or("");
        } else if let Some(comment) = rest.strip_prefix("<!--") {
            rest = comment.find("-->").and_then(|end| comment.get(end + 3..)).unwrap_or("");
        } else {
            let end = tag_end(rest);
            if is_block_tag(&rest[1..end]) && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            rest = rest.get(end + 1..).unwrap_or("");
        }
    }
    push_decoded(&mut out, rest);
    out
}

/// Writes the plain text of `body` next to its JSON export. The JSON keeps the markup, encodes
/// entities and escapes quotes and backslashes, so a secret holding such characters would not
/// match there as typed.
fn write_text_copy(json_file: &Path, body: Option<&ConfluenceBody>) -> Result<Option<PathBuf>> {
    let Some(storage) = body.and_then(ConfluenceBody::storage_value) else {
        return Ok(None);
    };
    let text = storage_to_text(storage);
    if text.trim().is_empty() {
        return Ok(None);
    }
    let file = json_file.with_extension("txt");
    std::fs::write(&file, text)?;
    Ok(Some(file))
}

/// Writes free text such as an upload comment or an edit note, as typed, next to its JSON export
/// when JSON would escape it, so a pasted `"key": "value"` document still matches its rule.
fn write_unescaped_note(
    json_file: &Path,
    kind: &str,
    note: Option<&str>,
) -> Result<Option<PathBuf>> {
    let Some(note) = note.filter(|note| crate::util::json_escapes(note)) else {
        return Ok(None);
    };
    let file = json_file.with_extension(format!("{kind}.txt"));
    std::fs::write(&file, note)?;
    Ok(Some(file))
}

fn sanitize_filename_component(value: &str) -> String {
    let sanitized: String = value
        .chars()
        .map(|ch| match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();

    let trimmed = crate::util::trim_file_name_edges(&sanitized);
    if trimmed.is_empty() { "page".to_string() } else { trimmed.to_string() }
}

/// An attachment found by the search, with the file still to download.
struct AttachmentTarget {
    index: usize,
    id: String,
    title: String,
    url: Url,
    size: Option<u64>,
    /// Where the attachment is shown in the Confluence UI.
    link: String,
}

/// Longest attachment title kept in a file name, in bytes; long ones keep their start and end.
const MAX_ATTACHMENT_TITLE_BYTES: usize = 100;

fn attachment_file_name(index: usize, id: &str, title: &str) -> String {
    // Zero-width and text-direction marks can disguise a file's real name.
    let title: String = title
        .chars()
        .map(|ch| match ch {
            '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}' => '_',
            c => c,
        })
        .collect();
    let title = crate::util::shorten_file_name(
        &sanitize_filename_component(&title),
        MAX_ATTACHMENT_TITLE_BYTES,
    );
    format!("{index}-{}-{title}", sanitize_filename_component(id))
}

fn origin_is_loopback(origin: &Origin) -> bool {
    match origin {
        Origin::Tuple(_, Host::Ipv4(ip), _) => ip.is_loopback(),
        Origin::Tuple(_, Host::Ipv6(ip), _) => ip.is_loopback(),
        Origin::Tuple(_, Host::Domain(domain), _) => domain.eq_ignore_ascii_case("localhost"),
        Origin::Opaque(_) => false,
    }
}

fn validate_attachment_redirect_target(
    origin: &Origin,
    next: &Url,
    https_only: bool,
) -> Result<()> {
    anyhow::ensure!(
        next.scheme() == "https" || (next.scheme() == "http" && !https_only),
        "Confluence attachment redirect does not use HTTPS"
    );
    anyhow::ensure!(
        next.username().is_empty() && next.password().is_none(),
        "Confluence attachment redirect URL must not contain credentials"
    );
    if next.origin() == *origin {
        return Ok(());
    }
    let host = next.host_str().context("Confluence attachment redirect URL has no host")?;
    let port = next
        .port_or_known_default()
        .context("Confluence attachment redirect URL has no valid port")?;
    let allow_loopback = origin_is_loopback(origin);
    let check_ip = |ip: std::net::IpAddr| -> Result<()> {
        if kingfisher_scanner::validation::http_validation::is_ssrf_safe_ip(&ip)
            || (allow_loopback && ip.is_loopback())
        {
            return Ok(());
        }
        bail!("Confluence attachment redirect targets blocked non-public IP address {ip}")
    };
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
        check_ip(ip)?;
    } else {
        use std::net::ToSocketAddrs;
        let resolved: Vec<std::net::SocketAddr> = (host, port)
            .to_socket_addrs()
            .map(Iterator::collect)
            .with_context(|| format!("Failed to resolve Confluence redirect host {host:?}"))?;
        let mut count = 0usize;
        for addr in resolved {
            count += 1;
            check_ip(addr.ip())?;
        }
        anyhow::ensure!(
            count > 0,
            "Confluence attachment redirect host {host:?} resolved to no addresses"
        );
    }
    Ok(())
}

/// Follow redirects with a single retry allowance for the whole download.
fn download_attachment_with_retry(
    client: &Client,
    auth: &ConfluenceAuth,
    url: &Url,
    dest: &Path,
    limit: Option<u64>,
) -> Result<bool> {
    enum Download {
        Redirect(Box<Url>),
        Complete(bool),
    }

    let origin = url.origin();
    let https_only = url.scheme() == "https";
    let mut url = url.clone();
    let mut retries = crate::util::AtlassianRetries::default();
    for _ in 0..=MAX_ATTACHMENT_REDIRECTS {
        // Cloud redirects to a pre-signed media URL; credentials stay with Confluence.
        let request = || {
            let request = client.get(url.clone());
            if url.origin() == origin { auth.apply(request) } else { request }
        };
        let result = retries.get(request, CONFLUENCE_CONNECTION_ERROR, |response| {
            let status = response.status();
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .context("Confluence attachment redirect has no Location")?;
                let next = response
                    .url()
                    .join(location)
                    .context("Confluence attachment redirect is not a valid URL")?;
                return Ok(Download::Redirect(Box::new(next)));
            }
            anyhow::ensure!(
                status.is_success(),
                "Confluence attachment download failed with status {status}"
            );
            crate::util::save_atlassian_attachment(response, dest, limit).map(Download::Complete)
        })?;
        match result {
            Download::Redirect(next) => {
                validate_attachment_redirect_target(&origin, &next, https_only)?;
                url = *next;
            }
            Download::Complete(saved) => return Ok(saved),
        }
    }
    bail!("Confluence attachment download redirected too many times")
}

/// Sizes in warnings, in the unit people compare against `--max-file-size`.
fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Downloads the attachments next to the exported pages, a few at a time.
fn download_attachments(
    targets: Vec<AttachmentTarget>,
    client: &Client,
    auth: &ConfluenceAuth,
    output_dir: &Path,
    limit: Option<u64>,
    paths: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    limits::try_run_bounded_ordered_sync(
        targets.into_iter(),
        VERSION_FETCH_CONCURRENCY,
        |target| {
            let AttachmentTarget { index, id, title, url, size, link } = target;
            if let (Some(limit), Some(size)) = (limit, size)
                && size > limit
            {
                warn!(
                    "Skipping Confluence attachment {title:?} ({id}): {} exceeds --max-file-size \
                     ({}); see {link}",
                    mib(size),
                    mib(limit)
                );
                return anyhow::Ok(None);
            }
            let dest = output_dir.join(attachment_file_name(index, &id, &title));
            let saved = match download_attachment_with_retry(client, auth, &url, &dest, limit) {
                Ok(saved) => saved,
                Err(error) => {
                    // One unreadable attachment, such as a restricted or removed one, must not
                    // end a scan of thousands.
                    let _ = std::fs::remove_file(&dest);
                    warn!("Skipping Confluence attachment {title:?} ({id}) at {link}: {error:#}");
                    return Ok(None);
                }
            };
            if !saved {
                warn!(
                    "Skipping Confluence attachment {title:?} ({id}): its download exceeds \
                     --max-file-size; see {link}"
                );
                return Ok(None);
            }
            Ok(Some((dest, link)))
        },
        |result| {
            if let Some(entry) = result? {
                paths.push(entry);
            }
            Ok(())
        },
    )
}

/// A database found by the search, whose rows are still to be fetched.
struct DatabaseTarget {
    index: usize,
    id: String,
    title: String,
    link: String,
}

#[derive(Debug)]
struct ConfluenceDatabaseField {
    id: String,
    name: Option<String>,
}

impl ConfluenceDatabaseField {
    fn from_value(v: &Value) -> Result<Self> {
        Ok(Self {
            id: crate::util::json_val::str_req(v, "id")?,
            name: crate::util::json_val::str_opt(v, "name"),
        })
    }
}

/// The rows of a database, as written to disk for scanning.
#[derive(Debug)]
struct ConfluenceDatabaseRows {
    id: String,
    title: String,
    fields: Vec<ConfluenceDatabaseField>,
    entries: Vec<serde_json::Value>,
}

impl ConfluenceDatabaseRows {
    fn to_value(&self) -> Value {
        let fields: Vec<Value> =
            self.fields.iter().map(|f| serde_json::json!({ "id": f.id, "name": f.name })).collect();
        serde_json::json!({
            "id": self.id,
            "title": self.title,
            "fields": fields,
            "entries": self.entries,
        })
    }
}

/// Every item of one paginated v2 list of a database; `part` is `fields` or `entries`.
#[inline(never)]
fn fetch_database_part(
    client: &Client,
    auth: &ConfluenceAuth,
    site_url: &Url,
    database_id: &str,
    part: &str,
) -> Result<Vec<Value>> {
    let mut first = site_url.clone();
    first
        .path_segments_mut()
        .map_err(|_| anyhow::anyhow!("Confluence URL cannot be used as an API base"))?
        .pop_if_empty()
        .extend(["api", "v2", "databases", database_id, part]);
    first.query_pairs_mut().append_pair("limit", &CONFLUENCE_PAGE_SIZE.to_string());

    let (items, _) = fetch_v2_list_values(client, auth, first, None).with_context(|| {
        format!(
            "Failed to fetch the {part} of database {database_id}; --include-databases uses \
             an experimental Confluence Cloud v2 API"
        )
    })?;
    Ok(items)
}

/// The text cells of a database as `field: text` lines, one block per row, so a secret holding
/// quotes or backslashes is matched as typed rather than as escaped in the JSON.
fn database_text(fields: &[ConfluenceDatabaseField], entries: &[serde_json::Value]) -> String {
    let mut out = String::new();
    for entry in entries {
        let Some(values) = entry.get("values").and_then(|values| values.as_object()) else {
            continue;
        };
        let mut wrote = false;
        for (field_id, value) in values {
            let Some(text) =
                value.get("plain").and_then(|text| text.as_str()).filter(|text| !text.is_empty())
            else {
                continue;
            };
            let name = fields
                .iter()
                .find(|field| &field.id == field_id)
                .and_then(|field| field.name.as_deref())
                .unwrap_or(field_id);
            out.push_str(&format!("{name}: {text}\n"));
            wrote = true;
        }
        if wrote {
            out.push('\n');
        }
    }
    out
}

/// Download pages matching a CQL query using the default content selection.
#[allow(clippy::ptr_arg)] // Preserve the original function signature.
pub fn download_pages_to_dir(
    confluence_url: Url,
    cql: &str,
    max_results: usize,
    ignore_certs: bool,
    output_dir: &PathBuf,
) -> Result<Vec<(PathBuf, String)>> {
    download_pages_to_dir_with_options(
        confluence_url,
        Some(cql),
        max_results,
        ignore_certs,
        output_dir,
        ConfluenceFetchOptions::default(),
    )
}

/// Download content selected by CQL, status listings, or both.
pub fn download_pages_to_dir_with_options(
    confluence_url: Url,
    cql: Option<&str>,
    max_results: usize,
    ignore_certs: bool,
    output_dir: &Path,
    options: ConfluenceFetchOptions,
) -> Result<Vec<(PathBuf, String)>> {
    std::fs::create_dir_all(output_dir)?;
    let mut pages = match cql {
        Some(cql) => search_content(confluence_url.clone(), cql, max_results, ignore_certs)?,
        None => Vec::new(),
    };
    if !options.statuses.is_empty() {
        pages.extend(list_pages_by_status(
            &confluence_url,
            &options.statuses,
            &options.spaces,
            max_results,
            ignore_certs,
            options.include_attachments,
        )?);
        // A page the query already returned is not scanned a second time.
        let mut seen = HashSet::new();
        pages.retain(|page| seen.insert(page.id.clone()));
    }
    let mut paths = Vec::new();
    let mut version_targets = Vec::new();
    let mut attachment_targets = Vec::new();
    let mut database_targets = Vec::new();
    // `webui` is relative to the same context path as the API.
    let site_url = normalize_confluence_base(&confluence_url);
    // Requests go to the API address. Behind the Atlassian API gateway, which a browser cannot
    // use, shown links use the site address the server reports; elsewhere `--url` is kept.
    let web_base = site_url.as_str().trim_end_matches('/').to_string();
    let use_reported_base = site_url.path().starts_with("/ex/confluence/");
    for (index, page) in pages.into_iter().enumerate() {
        let file =
            output_dir.join(format!("{index}-{}.json", sanitize_filename_component(&page.id)));
        std::fs::write(&file, serde_json::to_vec(&content_page_to_value(&page))?)?;
        let link_base = page
            .browse_base
            .clone()
            .filter(|_| use_reported_base)
            .unwrap_or_else(|| web_base.clone());
        let link = format!("{link_base}{}", page.links.webui);
        if options.include_attachments && page.content_type.as_deref() == Some("attachment") {
            if options.path_selection.skips_file_name(&page.title) {
                log::debug!(
                    "Not downloading Confluence attachment {:?}: its extension is skipped attachment={}",
                    page.title,
                    page.id.as_str()
                );
            } else {
                // Only a path on the Confluence site is followed, never a link to another host.
                let url = page
                    .links
                    .download
                    .as_deref()
                    .filter(|download| download.starts_with('/') && !download.starts_with("//"))
                    .and_then(|download| Url::parse(&format!("{web_base}{download}")).ok());
                match url {
                    Some(url) => attachment_targets.push(AttachmentTarget {
                        index,
                        id: page.id.clone(),
                        title: page.title.clone(),
                        url,
                        size: page.extensions.as_ref().and_then(|ext| ext.file_size),
                        link: link.clone(),
                    }),
                    None => log::debug!(
                        "Confluence attachment has no usable download link attachment={}",
                        page.id.as_str()
                    ),
                }
            }
        }
        if options.include_databases && page.content_type.as_deref() == Some("database") {
            database_targets.push(DatabaseTarget {
                index,
                id: page.id.clone(),
                title: page.title.clone(),
                link: link.clone(),
            });
        }
        let text_file = write_text_copy(&file, page.body.as_ref())?;
        let comment_file = write_unescaped_note(
            &file,
            "upload-comment",
            page.extensions.as_ref().and_then(|ext| ext.comment.as_deref()),
        )?;
        paths.push((file, link.clone()));
        if let Some(text_file) = text_file {
            paths.push((text_file, link.clone()));
        }
        if let Some(comment_file) = comment_file {
            paths.push((comment_file, link.clone()));
        }
        if options.include_versions {
            let (collection, comment_link) = match page.content_type.as_deref() {
                None | Some("page") => (Some("pages"), None),
                Some("blogpost") => (Some("blogposts"), None),
                Some("comment") => (comment_collection(page.extensions.as_ref()), Some(link)),
                // Attachments and other content have no version history of this kind.
                Some(_) => (None, None),
            };
            if let Some(collection) = collection {
                version_targets.push(VersionTarget {
                    index,
                    collection,
                    id: page.id,
                    link_base,
                    comment_link,
                });
            }
        }
    }

    if !version_targets.is_empty() || !attachment_targets.is_empty() || !database_targets.is_empty()
    {
        let auth = ConfluenceAuth::from_env()?;
        let client = build_client(ignore_certs)?;
        if !version_targets.is_empty() {
            let (client, auth, site_url) = (&client, &auth, &site_url);
            // Ordered bounded concurrency keeps the output order stable while requests overlap.
            limits::try_run_bounded_ordered_sync(
                version_targets.into_iter(),
                VERSION_FETCH_CONCURRENCY,
                |target| {
                    let versions =
                        fetch_page_versions(client, auth, site_url, target.collection, &target.id)?;
                    anyhow::Ok((target, versions))
                },
                |fetched| {
                    let (VersionTarget { index, id, link_base, comment_link, .. }, versions) =
                        fetched?;
                    for version in versions {
                        let file = output_dir.join(format!(
                            "{index}-{}.v{}.json",
                            sanitize_filename_component(&id),
                            version.version
                        ));
                        std::fs::write(
                            &file,
                            serde_json::to_vec(&confluence_page_version_to_value(&version))?,
                        )?;
                        let page_id =
                            form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>();
                        let link = comment_link.clone().unwrap_or_else(|| {
                            format!(
                                "{link_base}/pages/viewpage.action?pageId={page_id}&pageVersion={}",
                                version.version
                            )
                        });
                        let text_file = write_text_copy(&file, version.body.as_ref())?;
                        let message_file =
                            write_unescaped_note(&file, "message", version.message.as_deref())?;
                        paths.push((file, link.clone()));
                        if let Some(text_file) = text_file {
                            paths.push((text_file, link.clone()));
                        }
                        if let Some(message_file) = message_file {
                            paths.push((message_file, link));
                        }
                    }
                    anyhow::Ok(())
                },
            )?;
        }
        {
            let (client, auth, site_url) = (&client, &auth, &site_url);
            limits::try_run_bounded_ordered_sync(
                database_targets.into_iter(),
                VERSION_FETCH_CONCURRENCY,
                |target| {
                    let rows = (|| {
                        let raw_fields =
                            fetch_database_part(client, auth, site_url, &target.id, "fields")?;
                        let fields: Vec<ConfluenceDatabaseField> = raw_fields
                            .iter()
                            .map(ConfluenceDatabaseField::from_value)
                            .collect::<Result<Vec<_>>>()?;
                        let entries: Vec<serde_json::Value> =
                            fetch_database_part(client, auth, site_url, &target.id, "entries")?;
                        anyhow::Ok((fields, entries))
                    })();
                    (target, rows)
                },
                |(DatabaseTarget { index, id, title, link }, rows)| -> Result<()> {
                    // The API is experimental and refuses large databases, so one database that
                    // cannot be read must not hide the others.
                    let (fields, entries) = match rows {
                        Ok(rows) => rows,
                        Err(error) => {
                            warn!("Skipping Confluence database {id}: {error:#}");
                            return Ok(());
                        }
                    };
                    let text = database_text(&fields, &entries);
                    let rows = ConfluenceDatabaseRows { id, title, fields, entries };
                    let file = output_dir.join(format!(
                        "{index}-{}.rows.json",
                        sanitize_filename_component(&rows.id)
                    ));
                    std::fs::write(&file, serde_json::to_vec(&rows.to_value())?)?;
                    paths.push((file.clone(), link.clone()));
                    if !text.is_empty() {
                        let text_file = file.with_extension("txt");
                        std::fs::write(&text_file, text)?;
                        paths.push((text_file, link));
                    }
                    Ok(())
                },
            )?;
        }
        if !attachment_targets.is_empty() {
            let download_client = build_download_client(ignore_certs, &site_url)?;
            download_attachments(
                attachment_targets,
                &download_client,
                &auth,
                output_dir,
                options.max_attachment_bytes,
                &mut paths,
            )?;
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn pages_with_colliding_sanitized_ids_keep_separate_exports() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "page/name", "title": "First", "_links": {"webui": "/pages/first"}},
                    {"id": "page\\name", "title": "Second", "_links": {"webui": "/pages/second"}}
                ],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let output_dir = tempfile::tempdir().unwrap();
        let paths = with_confluence_token(|| {
            super::download_pages_to_dir(
                Url::parse(&server.uri()).unwrap(),
                "type=page",
                10,
                false,
                &output_dir.path().to_path_buf(),
            )
        })
        .unwrap();

        assert_eq!(paths.len(), 2);
        assert_ne!(paths[0].0, paths[1].0);
        for ((path, url), (id, webui)) in
            paths.iter().zip([("page/name", "/pages/first"), ("page\\name", "/pages/second")])
        {
            assert_eq!(url, &format!("{}{webui}", server.uri()));
            let content = tokio::fs::read(path).await.unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&content).unwrap()["id"], id);
        }
    }

    #[tokio::test]
    async fn empty_permission_filtered_pages_do_not_hide_later_results() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/proxy/rest/api/content/search"))
            .and(wiremock::matchers::query_param_is_missing("cursor"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [], "_links": {"next":"https://untrusted.example/rest/api/content/search?cursor=next"}
            }))).expect(1).mount(&server).await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/proxy/rest/api/content/search"))
            .and(wiremock::matchers::query_param("cursor", "next"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{"id":"last", "title":"Visible", "_links":{"webui":"/pages/last"}}], "_links": {}
            }))).expect(1).mount(&server).await;
        let pages = with_confluence_token(|| {
            super::search_pages(
                Url::parse(&format!("{}/proxy/rest/api", server.uri())).unwrap(),
                "type=page",
                10,
                false,
            )
        })
        .unwrap();
        assert_eq!(pages[0].id, "last");
    }

    #[tokio::test]
    async fn fresh_empty_cursors_are_bounded_even_with_unlimited_results() {
        use kingfisher_scanner::validation::limits::NetworkLimits;

        for unlimited_results in [false, true] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(|request: &wiremock::Request| {
                    let cursor = request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == "cursor")
                        .map(|(_, value)| value.parse::<usize>().unwrap())
                        .unwrap_or(0);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "results": [],
                        "_links": {"next": format!("?cursor={}", cursor + 1)}
                    }))
                })
                .expect(super::MAX_CONSECUTIVE_EMPTY_PAGES as u64)
                .mount(&server)
                .await;
            let pages = NetworkLimits { unlimited_results, ..Default::default() }
                .sync_scope(|| {
                    with_confluence_token(|| {
                        search_pages(Url::parse(&server.uri()).unwrap(), "type=page", 100, false)
                    })
                })
                .unwrap();
            assert!(pages.is_empty());
        }
    }

    #[tokio::test]
    async fn empty_page_budget_preserves_already_collected_results() {
        use kingfisher_scanner::validation::limits::NetworkLimits;

        for unlimited_results in [false, true] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(|request: &wiremock::Request| {
                    let cursor = request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == "cursor")
                        .map(|(_, value)| value.parse::<usize>().unwrap())
                        .unwrap_or(0);
                    let results = if cursor == 0 {
                        json!([{"id": "kept", "title": "Visible", "_links": {"webui": "/page"}}])
                    } else {
                        json!([])
                    };
                    ResponseTemplate::new(200).set_body_json(json!({
                        "results": results,
                        "_links": {"next": format!("?cursor={}", cursor + 1)}
                    }))
                })
                .expect((super::MAX_CONSECUTIVE_EMPTY_PAGES + 1) as u64)
                .mount(&server)
                .await;
            let pages = NetworkLimits { unlimited_results, ..Default::default() }
                .sync_scope(|| {
                    with_confluence_token(|| {
                        search_pages(Url::parse(&server.uri()).unwrap(), "type=page", 100, false)
                    })
                })
                .unwrap();
            assert_eq!(pages.len(), 1);
            assert_eq!(pages[0].id, "kept");
        }
    }

    #[tokio::test]
    async fn intermittent_visible_pages_reset_the_empty_page_budget() {
        use kingfisher_scanner::validation::limits::NetworkLimits;

        let server = MockServer::start().await;
        let final_cursor = 2 * super::MAX_CONSECUTIVE_EMPTY_PAGES;
        Mock::given(method("GET"))
            .respond_with(move |request: &wiremock::Request| {
                let cursor = request.url.query_pairs()
                    .find(|(key, _)| key == "cursor")
                    .map(|(_, value)| value.parse::<usize>().unwrap())
                    .unwrap_or(0);
                let results = if cursor % super::MAX_CONSECUTIVE_EMPTY_PAGES == 0 {
                    json!([{"id": cursor.to_string(), "title": "Visible", "_links": {"webui": "/page"}}])
                } else { json!([]) };
                let links = if cursor < final_cursor {
                    json!({"next": format!("?cursor={}", cursor + 1)})
                } else { json!({}) };
                ResponseTemplate::new(200).set_body_json(json!({"results": results, "_links": links}))
            })
            .expect((final_cursor + 1) as u64)
            .mount(&server).await;
        let pages = NetworkLimits { unlimited_results: true, ..Default::default() }
            .sync_scope(|| {
                with_confluence_token(|| {
                    search_pages(Url::parse(&server.uri()).unwrap(), "type=page", 1, false)
                })
            })
            .unwrap();
        assert_eq!(pages.len(), 3);
    }

    #[tokio::test]
    async fn confluence_rate_limits_have_a_bounded_retry_policy() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .expect(4)
            .mount(&server)
            .await;
        let error = with_confluence_token(|| {
            super::search_pages(Url::parse(&server.uri()).unwrap(), "type=page", 10, false)
        })
        .unwrap_err();
        assert!(error.to_string().contains("429"));
    }
    use super::{next_page_url, normalize_confluence_base, search_pages};
    use kingfisher_core::url::Url;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param, query_param_is_missing},
    };

    fn with_confluence_token<T>(f: impl FnOnce() -> T) -> T {
        temp_env::with_vars(
            [("KF_CONFLUENCE_TOKEN", Some("test-token")), ("KF_CONFLUENCE_USER", None)],
            f,
        )
    }

    fn api_url() -> Url {
        Url::parse("https://example.atlassian.net/wiki/rest/api/content/search").expect("API URL")
    }

    #[test]
    fn normalize_confluence_base_adds_the_cloud_wiki_context_path() {
        let normalized =
            normalize_confluence_base(&Url::parse("https://example.atlassian.net").unwrap());
        assert_eq!(normalized.as_str(), "https://example.atlassian.net/wiki");

        let with_slash =
            normalize_confluence_base(&Url::parse("https://example.atlassian.net/").unwrap());
        assert_eq!(with_slash.as_str(), "https://example.atlassian.net/wiki");
    }

    #[test]
    fn normalize_confluence_base_does_not_double_the_wiki_segment() {
        let normalized =
            normalize_confluence_base(&Url::parse("https://example.atlassian.net/wiki").unwrap());
        assert_eq!(normalized.as_str(), "https://example.atlassian.net/wiki");
    }

    #[test]
    fn normalize_confluence_base_leaves_self_hosted_and_explicit_paths_alone() {
        let server =
            normalize_confluence_base(&Url::parse("https://confluence.example.com").unwrap());
        assert_eq!(server.as_str(), "https://confluence.example.com/");

        let context =
            normalize_confluence_base(&Url::parse("https://example.com/confluence").unwrap());
        assert_eq!(context.as_str(), "https://example.com/confluence");

        let explicit =
            normalize_confluence_base(&Url::parse("https://example.atlassian.net/other").unwrap());
        assert_eq!(explicit.as_str(), "https://example.atlassian.net/other");
    }

    #[test]
    fn next_page_url_keeps_the_wiki_context_path() {
        let next = next_page_url(
            &api_url(),
            "/rest/api/content/search?cql=label+%3D+secret&cursor=abc123&limit=25&expand=body.storage",
            "label = secret",
            25,
        )
        .expect("next URL should be built");

        assert_eq!(next.path(), "/wiki/rest/api/content/search");
        assert_eq!(next.host_str(), Some("example.atlassian.net"));
        assert!(next.query().expect("query").contains("cursor=abc123"));
    }

    #[test]
    fn next_page_url_restores_parameters_the_server_dropped() {
        // Atlassian's own documented `next` example omits `expand`.
        let next = next_page_url(
            &api_url(),
            "/rest/api/content/search?limit=25&cursor=abc123",
            "label = secret",
            25,
        )
        .expect("next URL should be built");

        let pairs: Vec<(String, String)> =
            next.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        assert!(pairs.contains(&("expand".to_string(), "body.storage".to_string())));
        assert!(pairs.contains(&("cql".to_string(), "label = secret".to_string())));
        assert!(pairs.contains(&("cursor".to_string(), "abc123".to_string())));
        assert_eq!(pairs.iter().filter(|(k, _)| k == "limit").count(), 1);
    }

    #[test]
    fn next_page_url_accepts_server_data_center_offset_links() {
        let next = next_page_url(
            &api_url(),
            "/rest/api/content/search?cql=label+%3D+secret&start=25&limit=25",
            "label = secret",
            25,
        )
        .expect("next URL should be built");

        assert!(next.query().expect("query").contains("start=25"));
    }

    #[test]
    fn next_page_url_rejects_links_without_pagination_state() {
        assert!(
            next_page_url(&api_url(), "/rest/api/content/search?cql=x", "x", 25).is_none(),
            "links without pagination state must not be followed"
        );
        assert!(
            next_page_url(&api_url(), "/rest/api/content/search", "x", 25).is_none(),
            "links without a query string must not be followed"
        );
    }

    #[tokio::test]
    async fn search_pages_follows_cursor_based_next_link() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .and(query_param("cql", "label = secret"))
            .and(query_param_is_missing("cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "1", "title": "first", "_links": {"webui": "/pages/1"}}
                ],
                "_links": {
                    "next": "/rest/api/content/search?cql=label+%3D+secret&cursor=abc123&limit=1&expand=body.storage"
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .and(query_param("cursor", "abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "2", "title": "second", "_links": {"webui": "/pages/2"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;

        let confluence_url = Url::parse(&server.uri()).expect("server URL");
        let pages =
            with_confluence_token(|| search_pages(confluence_url, "label = secret", 10, false))
                .expect("pages should be fetched");

        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].id, "1");
        assert_eq!(pages[1].id, "2");
    }

    #[tokio::test]
    async fn search_pages_preserves_wiki_context_path_on_cloud() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        // Cloud returns `next` without the `/wiki` the request needs.
        Mock::given(method("GET"))
            .and(path("/wiki/rest/api/content/search"))
            .and(query_param_is_missing("cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "1", "title": "first", "_links": {"webui": "/pages/1"}}
                ],
                "_links": {
                    "next": "/rest/api/content/search?cql=label+%3D+secret&cursor=abc123&limit=1&expand=body.storage"
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/wiki/rest/api/content/search"))
            .and(query_param("cursor", "abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "2", "title": "second", "_links": {"webui": "/pages/2"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;

        let confluence_url = Url::parse(&format!("{}/wiki", server.uri())).expect("server URL");
        let pages =
            with_confluence_token(|| search_pages(confluence_url, "label = secret", 10, false))
                .expect("pages should be fetched");

        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].id, "1");
        assert_eq!(pages[1].id, "2");
    }

    #[tokio::test]
    async fn search_pages_rejects_repeated_pagination_links() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .and(query_param_is_missing("cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "1", "title": "first", "_links": {"webui": "/pages/1"}}
                ],
                "_links": {"next": "/rest/api/content/search?cursor=abc123"}
            })))
            .mount(&server)
            .await;

        // The cursor never changes, so the mock may only be hit once.
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .and(query_param("cursor", "abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [],
                "_links": {"next": "/rest/api/content/search?cursor=abc123"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let confluence_url = Url::parse(&server.uri()).expect("server URL");
        let error =
            with_confluence_token(|| search_pages(confluence_url, "label = secret", 50, false))
                .expect_err("repeated cursor must fail clearly");

        assert!(error.to_string().contains("repeated a pagination link"));
    }

    #[tokio::test]
    async fn search_pages_stops_once_max_results_reached_without_following_next() {
        if std::net::TcpListener::bind(("127.0.0.1", 0)).is_err() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "1", "title": "first", "_links": {"webui": "/pages/1"}},
                    {"id": "2", "title": "second", "_links": {"webui": "/pages/2"}}
                ],
                "_links": {
                    "next": "/rest/api/content/search?cursor=should-not-be-fetched"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let confluence_url = Url::parse(&server.uri()).expect("server URL");
        let pages =
            with_confluence_token(|| search_pages(confluence_url, "label = secret", 1, false))
                .expect("pages should be fetched");

        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].id, "1");
    }
    #[tokio::test]
    async fn unlimited_search_results_preserve_server_pagination() {
        use kingfisher_scanner::validation::limits::NetworkLimits;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .and(query_param("limit", super::CONFLUENCE_PAGE_SIZE.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "1", "title": "first", "_links": {"webui": "/pages/1"}},
                    {"id": "2", "title": "second", "_links": {"webui": "/pages/2"}}
                ],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let pages = NetworkLimits { unlimited_results: true, ..Default::default() }
            .sync_scope(|| {
                with_confluence_token(|| {
                    search_pages(Url::parse(&server.uri()).unwrap(), "label = secret", 1, false)
                })
            })
            .unwrap();
        assert_eq!(pages.len(), 2);
        assert!(!NetworkLimits::current().unlimited_results);
    }

    #[tokio::test]
    async fn download_pages_to_dir_sanitizes_page_id() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "../../escape", "title": "first", "_links": {"webui": "/pages/1"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;

        let dir = tempfile::TempDir::new().unwrap();
        let output_dir = dir.path().to_path_buf();
        let paths = with_confluence_token(|| {
            super::download_pages_to_dir_with_options(
                Url::parse(&server.uri()).unwrap(),
                Some("type=page"),
                5,
                false,
                &output_dir,
                super::ConfluenceFetchOptions::default(),
            )
        })
        .unwrap();

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0.parent(), Some(output_dir.as_path()));
    }

    fn version(number: u64, body: &str) -> serde_json::Value {
        json!({
            "number": number,
            "createdAt": "2026-01-02T00:00:00.000Z",
            "page": {"id": "42", "title": "Runbook", "body": {"storage": {"value": body}}}
        })
    }

    async fn mount_search(server: &MockServer, prefix: &str) {
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/rest/api/content/search")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"id": "42", "title": "Runbook", "_links": {"webui": "/pages/42"}}],
                "_links": {}
            })))
            .mount(server)
            .await;
    }

    fn download_with_versions(
        base: &str,
        dir: &std::path::Path,
        include_versions: bool,
    ) -> anyhow::Result<Vec<(std::path::PathBuf, String)>> {
        with_confluence_token(|| {
            super::download_pages_to_dir_with_options(
                Url::parse(base).unwrap(),
                Some("type=page"),
                5,
                false,
                dir,
                super::ConfluenceFetchOptions { include_versions, ..Default::default() },
            )
        })
    }

    #[tokio::test]
    async fn versions_are_not_requested_unless_enabled() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), false).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn include_versions_writes_older_versions_and_skips_the_current_one() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .and(query_param("body-format", "storage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    version(3, "current-body"),
                    version(2, "removed-secret"),
                    version(1, "first-body")
                ],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        let links: Vec<&str> = paths.iter().map(|(_, link)| link.as_str()).collect();
        assert_eq!(
            links,
            [
                format!("{}/pages/42", server.uri()),
                format!("{}/pages/viewpage.action?pageId=42&pageVersion=2", server.uri()),
                format!("{}/pages/viewpage.action?pageId=42&pageVersion=2", server.uri()),
                format!("{}/pages/viewpage.action?pageId=42&pageVersion=1", server.uri()),
                format!("{}/pages/viewpage.action?pageId=42&pageVersion=1", server.uri()),
            ]
        );
        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            ["0-42.json", "0-42.v2.json", "0-42.v2.txt", "0-42.v1.json", "0-42.v1.txt"]
        );
        let old = std::fs::read_to_string(&paths[1].0).unwrap();
        assert!(old.contains("removed-secret"));
        assert!(!old.contains("current-body"));
    }

    #[tokio::test]
    async fn versions_follow_cursor_pagination_under_the_context_path() {
        let server = MockServer::start().await;
        mount_search(&server, "/wiki").await;
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/pages/42/versions"))
            .and(query_param_is_missing("cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [version(3, "current"), version(2, "second")],
                "_links": {"next": "/wiki/api/v2/pages/42/versions?limit=100&cursor=abc"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/pages/42/versions"))
            .and(query_param("cursor", "abc"))
            .and(query_param("body-format", "storage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [version(1, "first")],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths =
            download_with_versions(&format!("{}/wiki", server.uri()), dir.path(), true).unwrap();

        assert_eq!(paths.len(), 5);
        assert!(paths[3].0.ends_with("0-42.v1.json"));
    }

    #[tokio::test]
    async fn a_page_with_only_its_current_version_has_nothing_older() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [version(1, "only")],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn a_failed_version_request_names_the_v2_api() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let error = download_with_versions(&server.uri(), dir.path(), true).unwrap_err();

        assert!(error.to_string().contains("--include-versions uses the Confluence Cloud v2 API"));
    }

    #[test]
    fn versions_next_url_stays_on_our_host_and_requires_a_cursor() {
        let first = Url::parse(
            "https://example.atlassian.net/wiki/api/v2/pages/42/versions?body-format=storage&limit=100",
        )
        .unwrap();

        let next = super::versions_next_url(
            &first,
            "https://untrusted.example/wiki/api/v2/pages/42/versions?limit=100&cursor=abc",
        )
        .expect("next URL should be built");
        assert_eq!(next.host_str(), Some("example.atlassian.net"));
        assert!(next.query_pairs().any(|(k, v)| k == "cursor" && v == "abc"));
        assert!(next.query_pairs().any(|(k, v)| k == "body-format" && v == "storage"));

        assert!(
            super::versions_next_url(&first, "/wiki/api/v2/pages/42/versions?limit=100").is_none()
        );
    }

    #[tokio::test]
    async fn include_versions_uses_the_endpoint_of_each_content_type() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "42", "type": "page", "title": "Page", "_links": {"webui": "/pages/42"}},
                    {"id": "7", "type": "comment", "title": "Re: Page", "_links": {"webui": "/pages/42"}},
                    {"id": "att9", "type": "attachment", "title": "a.pdf", "_links": {"webui": "/pages/42"}},
                    {"id": "5", "type": "blogpost", "title": "Post", "_links": {"webui": "/blog/5"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;
        for collection in ["pages/42", "blogposts/5"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v2/{collection}/versions")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "results": [version(3, "current"), version(2, "earlier")],
                    "_links": {}
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        for other in ["pages/7", "pages/att9", "blogposts/7", "blogposts/att9"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v2/{other}/versions")))
                .respond_with(ResponseTemplate::new(404))
                .expect(0)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        let mut names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "0-42.json",
                "0-42.v2.json",
                "0-42.v2.txt",
                "1-7.json",
                "2-att9.json",
                "3-5.json",
                "3-5.v2.json",
                "3-5.v2.txt"
            ]
        );
    }

    fn comment_version(number: u64, body: &str) -> serde_json::Value {
        json!({
            "number": number,
            "createdAt": "2026-01-02T00:00:00.000Z",
            "comment": {"id": "7", "body": {"storage": {"value": body}}}
        })
    }

    #[tokio::test]
    async fn comment_versions_use_the_endpoint_of_where_the_comment_was_left() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "7", "type": "comment", "title": "Re: Page",
                     "extensions": {"location": "footer"}, "_links": {"webui": "/pages/42?c=7"}},
                    {"id": "8", "type": "comment", "title": "Re: Page",
                     "extensions": {"location": "inline"}, "_links": {"webui": "/pages/42?c=8"}},
                    {"id": "9", "type": "comment", "title": "Re: Page",
                     "extensions": {"location": "resolved"}, "_links": {"webui": "/pages/42?c=9"}},
                    {"id": "10", "type": "comment", "title": "Re: Page",
                     "_links": {"webui": "/pages/42?c=10"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;
        for collection in ["footer-comments/7", "inline-comments/8", "inline-comments/9"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v2/{collection}/versions")))
                .and(query_param("body-format", "storage"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "results": [comment_version(2, "current"), comment_version(1, "edited-out")],
                    "_links": {}
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        // Without a known location there is no endpoint to ask.
        Mock::given(method("GET"))
            .and(path("/api/v2/footer-comments/10/versions"))
            .respond_with(ResponseTemplate::new(404))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "0-7.json",
                "1-8.json",
                "2-9.json",
                "3-10.json",
                "0-7.v1.json",
                "0-7.v1.txt",
                "1-8.v1.json",
                "1-8.v1.txt",
                "2-9.v1.json",
                "2-9.v1.txt",
            ]
        );
        assert!(std::fs::read_to_string(&paths[4].0).unwrap().contains("edited-out"));
        // A comment version has no URL of its own, so it points at the comment.
        assert_eq!(paths[4].1, format!("{}/pages/42?c=7", server.uri()));
        assert_eq!(paths[6].1, format!("{}/pages/42?c=8", server.uri()));
    }

    fn listed(id: &str) -> serde_json::Value {
        json!({
            "id": id,
            "title": "Old page",
            "body": {"storage": {"value": format!("body-{id}")}},
            "_links": {"webui": format!("/pages/{id}")}
        })
    }

    fn download_with_status(
        base: &str,
        dir: &std::path::Path,
        cql: Option<&str>,
        max_results: usize,
        options: super::ConfluenceFetchOptions,
    ) -> anyhow::Result<Vec<(std::path::PathBuf, String)>> {
        with_confluence_token(|| {
            super::download_pages_to_dir_with_options(
                Url::parse(base).unwrap(),
                cql,
                max_results,
                false,
                dir,
                options,
            )
        })
    }

    fn archived() -> super::ConfluenceFetchOptions {
        super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Archived],
            ..Default::default()
        }
    }

    /// The listing also asks for blog posts; none unless a test says otherwise.
    async fn mount_no_blog_posts(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("type", "blogpost"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"results": [], "_links": {}})),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn status_listing_fetches_bodies_and_follows_the_next_link() {
        let server = MockServer::start().await;
        mount_no_blog_posts(&server).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("type", "page"))
            .and(query_param("status", "archived"))
            .and(query_param("expand", "body.storage"))
            .and(query_param_is_missing("start"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [listed("7")],
                "_links": {"next": "/rest/api/content?next=true&limit=100&start=1"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        // The next link carries only the offset: the body, type and status must come along.
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("start", "1"))
            .and(query_param("status", "archived"))
            .and(query_param("type", "page"))
            .and(query_param("expand", "body.storage"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results": [listed("8")], "_links": {}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, archived()).unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0-7.json", "0-7.txt", "1-8.json", "1-8.txt"]);
        assert_eq!(paths[0].1, format!("{}/pages/7", server.uri()));
        assert!(std::fs::read_to_string(&paths[0].0).unwrap().contains("body-7"));
        assert!(std::fs::read_to_string(&paths[2].0).unwrap().contains("body-8"));
    }

    #[tokio::test]
    async fn status_listing_sends_every_status_and_lists_each_space() {
        let server = MockServer::start().await;
        mount_no_blog_posts(&server).await;
        for space in ["ABC", "XYZ"] {
            Mock::given(method("GET"))
                .and(path("/rest/api/content"))
                .and(query_param("type", "page"))
                .and(query_param("spaceKey", space))
                .respond_with(move |request: &wiremock::Request| {
                    let statuses: Vec<String> = request
                        .url
                        .query_pairs()
                        .filter(|(key, _)| key == "status")
                        .map(|(_, value)| value.into_owned())
                        .collect();
                    if statuses != ["archived", "trashed"] {
                        return ResponseTemplate::new(400);
                    }
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"results": [listed(space)], "_links": {}}))
                })
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();
        let options = super::ConfluenceFetchOptions {
            statuses: vec![
                super::ConfluenceContentStatus::Archived,
                super::ConfluenceContentStatus::Trashed,
            ],
            spaces: vec!["ABC".into(), "XYZ".into()],
            ..Default::default()
        };

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0-ABC.json", "0-ABC.txt", "1-XYZ.json", "1-XYZ.txt"]);
    }

    #[tokio::test]
    async fn status_results_are_numbered_after_the_search_results() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        mount_no_blog_posts(&server).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("type", "page"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results": [listed("7")], "_links": {}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths =
            download_with_status(&server.uri(), dir.path(), Some("type=page"), 10, archived())
                .unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0-42.json", "1-7.json", "1-7.txt"]);
    }

    #[tokio::test]
    async fn max_results_limits_the_status_listing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("type", "page"))
            .and(query_param("limit", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [listed("7")],
                "_links": {"next": "/rest/api/content?next=true&limit=1&start=1&type=page&status=archived"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 1, archived()).unwrap();

        assert_eq!(paths.len(), 2);
    }

    #[tokio::test]
    async fn draft_content_is_requested_with_the_draft_status() {
        let server = MockServer::start().await;
        mount_no_blog_posts(&server).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("type", "page"))
            .and(query_param("status", "draft"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results": [listed("9")], "_links": {}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let options = super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Draft],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        assert_eq!(paths.len(), 2);
    }

    #[tokio::test]
    async fn status_listing_includes_blog_posts() {
        let server = MockServer::start().await;
        for (content_type, results) in [("page", json!([])), ("blogpost", json!([listed("5")]))] {
            Mock::given(method("GET"))
                .and(path("/rest/api/content"))
                .and(query_param("type", content_type))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"results": results, "_links": {}})),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, archived()).unwrap();

        assert_eq!(paths.len(), 2);
        assert!(paths[0].0.ends_with("0-5.json"));
    }

    #[tokio::test]
    async fn the_result_limit_covers_every_status_of_the_listing() {
        let server = MockServer::start().await;
        mount_no_blog_posts(&server).await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content"))
            .and(query_param("type", "page"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results": [listed("7")], "_links": {}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        // The one allowed page is used up, so the current pages are not listed at all.
        for current_listing in ["/api/v2/pages", "/api/v2/blogposts"] {
            Mock::given(method("GET"))
                .and(path(current_listing))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&server)
                .await;
        }
        let options = super::ConfluenceFetchOptions {
            statuses: vec![
                super::ConfluenceContentStatus::Archived,
                super::ConfluenceContentStatus::Current,
            ],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 1, options).unwrap();

        assert_eq!(paths.len(), 2);
    }

    #[tokio::test]
    async fn current_blog_posts_without_a_type_use_the_blog_post_versions_endpoint() {
        let server = MockServer::start().await;
        mount_v2_list(&server, "/api/v2/pages", json!([])).await;
        mount_v2_list(
            &server,
            "/api/v2/blogposts",
            json!([{"id": "5", "title": "Post", "_links": {"webui": "/blog/5"}}]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/blogposts/5/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [version(3, "current"), version(2, "earlier")],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/5/versions"))
            .respond_with(ResponseTemplate::new(404))
            .expect(0)
            .mount(&server)
            .await;
        let options = super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Current],
            include_versions: true,
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"0-5.v2.json".to_string()), "{names:?}");
    }

    #[test]
    fn a_listing_next_link_gets_back_the_parameters_it_leaves_out() {
        let first = Url::parse(
            "https://example.atlassian.net/wiki/api/v2/pages?status=current&body-format=storage&limit=100",
        )
        .unwrap();

        let next = super::list_next_url(&first, "/wiki/api/v2/pages?cursor=abc&limit=50")
            .expect("next URL should be built");
        let pairs: Vec<_> =
            next.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        assert!(pairs.contains(&("cursor".to_owned(), "abc".to_owned())));
        assert!(pairs.contains(&("body-format".to_owned(), "storage".to_owned())));
        assert!(pairs.contains(&("status".to_owned(), "current".to_owned())));
        // What the server did send wins over the first request.
        assert!(pairs.contains(&("limit".to_owned(), "50".to_owned())));
        assert_eq!(pairs.iter().filter(|(k, _)| k == "limit").count(), 1);
    }

    #[tokio::test]
    async fn a_listing_goes_on_past_an_empty_page_that_has_a_next_link() {
        let server = MockServer::start().await;
        mount_v2_list(&server, "/api/v2/blogposts", json!([])).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages"))
            .and(query_param("cursor", "a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"id": "9", "title": "Later", "_links": {"webui": "/pages/9"}}],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [],
                "_links": {"next": "/api/v2/pages?cursor=a&limit=100"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let options = super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Current],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        assert!(paths.iter().any(|(p, _)| p.ends_with("0-9.json")), "{paths:?}");
    }

    #[tokio::test]
    async fn endless_empty_pages_do_not_loop_forever() {
        let server = MockServer::start().await;
        mount_v2_list(&server, "/api/v2/blogposts", json!([])).await;
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = counter.clone();
        Mock::given(method("GET"))
            .and(path("/api/v2/pages"))
            .respond_with(move |_: &wiremock::Request| {
                let n = served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "results": [],
                    "_links": {"next": format!("/api/v2/pages?cursor=c{n}&limit=100")}
                }))
            })
            .mount(&server)
            .await;
        let options = super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Current],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        assert!(paths.is_empty());
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            super::MAX_CONSECUTIVE_EMPTY_PAGES
        );
    }

    #[tokio::test]
    async fn a_failed_current_listing_names_the_v2_api() {
        let server = MockServer::start().await;
        mount_v2_list(&server, "/api/v2/blogposts", json!([])).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let options = super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Current],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let error = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap_err();

        assert!(format!("{error:#}").contains("Confluence Cloud v2 API"));
    }

    fn current() -> super::ConfluenceFetchOptions {
        super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Current],
            spaces: vec!["HELP".to_owned()],
            include_attachments: true,
            ..Default::default()
        }
    }

    async fn mount_space(server: &MockServer, key: &str, found: bool) {
        let results = if found { json!([{"id": "9", "key": key}]) } else { json!([]) };
        Mock::given(method("GET"))
            .and(path("/api/v2/spaces"))
            .and(query_param("keys", key))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"results": results, "_links": {}})),
            )
            .mount(server)
            .await;
    }

    async fn mount_v2_list(server: &MockServer, list_path: &str, results: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(list_path))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"results": results, "_links": {}})),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn current_pages_and_their_attachments_are_listed_through_the_pages_api() {
        let server = MockServer::start().await;
        mount_space(&server, "HELP", true).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/spaces/9/pages"))
            .and(query_param("status", "current"))
            .and(query_param("body-format", "storage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{
                    "id": "11",
                    "title": "Templates",
                    "body": {"storage": {"value": "<p>page-text</p>"}},
                    "_links": {"webui": "/spaces/HELP/pages/11"}
                }],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        mount_v2_list(&server, "/api/v2/spaces/9/blogposts", json!([])).await;
        mount_v2_list(
            &server,
            "/api/v2/pages/11/attachments",
            json!([{
                "id": "att5",
                "title": "form.txt",
                "fileSize": 3,
                "webuiLink": "/pages/viewpageattachments.action?pageId=11&preview=%2F11%2F5%2Fform.txt",
                "downloadLink": "/rest/api/content/11/child/attachment/att5/download"
            }]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/11/child/attachment/att5/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"abc".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        // Neither the search nor the content listing is used for current pages.
        for index_backed in ["/rest/api/content/search", "/rest/api/content"] {
            Mock::given(method("GET"))
                .and(path(index_backed))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, current()).unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0-11.json", "0-11.txt", "1-att5.json", "1-att5-form.txt"]);
        assert_eq!(paths[0].1, format!("{}/spaces/HELP/pages/11", server.uri()));
        assert_eq!(
            paths[3].1,
            format!(
                "{}/pages/viewpageattachments.action?pageId=11&preview=%2F11%2F5%2Fform.txt",
                server.uri()
            )
        );
        assert_eq!(std::fs::read(&paths[3].0).unwrap(), b"abc");
    }

    #[tokio::test]
    async fn without_a_space_the_whole_site_is_listed() {
        let server = MockServer::start().await;
        mount_v2_list(
            &server,
            "/api/v2/pages",
            json!([{"id": "1", "title": "A", "_links": {"webui": "/pages/1"}}]),
        )
        .await;
        mount_v2_list(
            &server,
            "/api/v2/blogposts",
            json!([{"id": "2", "title": "B", "_links": {"webui": "/blog/2"}}]),
        )
        .await;
        let options = super::ConfluenceFetchOptions {
            statuses: vec![super::ConfluenceContentStatus::Current],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        assert_eq!(paths.len(), 2);
        assert!(paths[0].0.ends_with("0-1.json"));
        assert!(paths[1].0.ends_with("1-2.json"));
    }

    #[tokio::test]
    async fn a_page_the_query_already_returned_is_not_scanned_twice() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        mount_space(&server, "HELP", true).await;
        mount_v2_list(
            &server,
            "/api/v2/spaces/9/pages",
            json!([
                {"id": "42", "title": "Runbook", "_links": {"webui": "/pages/42"}},
                {"id": "43", "title": "Other", "_links": {"webui": "/pages/43"}}
            ]),
        )
        .await;
        mount_v2_list(&server, "/api/v2/spaces/9/blogposts", json!([])).await;
        let options = super::ConfluenceFetchOptions { include_attachments: false, ..current() };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), Some("type=page"), 10, options)
            .unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0-42.json", "1-43.json"]);
    }

    #[tokio::test]
    async fn an_unknown_space_lists_nothing_and_does_not_stop_the_scan() {
        let server = MockServer::start().await;
        mount_space(&server, "NOPE", false).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/spaces/9/pages"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let options =
            super::ConfluenceFetchOptions { spaces: vec!["NOPE".to_owned()], ..current() };
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, options).unwrap();

        assert!(paths.is_empty());
    }

    #[tokio::test]
    async fn attachments_that_cannot_be_listed_are_skipped() {
        let server = MockServer::start().await;
        mount_space(&server, "HELP", true).await;
        mount_v2_list(
            &server,
            "/api/v2/spaces/9/pages",
            json!([{"id": "11", "title": "A", "_links": {"webui": "/pages/11"}}]),
        )
        .await;
        mount_v2_list(&server, "/api/v2/spaces/9/blogposts", json!([])).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/11/attachments"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_status(&server.uri(), dir.path(), None, 10, current()).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[test]
    fn list_next_url_stays_on_our_host_and_requires_pagination_state() {
        let first = Url::parse(
            "https://example.atlassian.net/wiki/rest/api/content?type=page&status=archived",
        )
        .unwrap();

        let next = super::list_next_url(
            &first,
            "https://untrusted.example/rest/api/content?next=true&start=100&type=page",
        )
        .expect("next URL should be built");
        assert_eq!(next.host_str(), Some("example.atlassian.net"));
        assert_eq!(next.path(), "/wiki/rest/api/content");
        assert!(next.query_pairs().any(|(k, v)| k == "start" && v == "100"));

        assert!(super::list_next_url(&first, "/rest/api/content?type=page").is_none());
    }

    const DOWNLOAD: &str = "/rest/api/content/1/child/attachment/att9/download";

    async fn mount_attachment_search(server: &MockServer, download: &str, size: Option<u64>) {
        let mut attachment = json!({
            "id": "att9",
            "type": "attachment",
            "title": "report.pdf",
            "_links": {"webui": "/pages/viewpageattachments.action?pageId=1", "download": download}
        });
        if let Some(size) = size {
            attachment["extensions"] = json!({"fileSize": size, "mediaType": "application/pdf"});
        }
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results": [attachment], "_links": {}})),
            )
            .mount(server)
            .await;
    }

    fn download_attachments_with(
        base: &str,
        dir: &std::path::Path,
        include_attachments: bool,
        max_attachment_bytes: Option<u64>,
    ) -> anyhow::Result<Vec<(std::path::PathBuf, String)>> {
        with_confluence_token(|| {
            super::download_pages_to_dir_with_options(
                Url::parse(base).unwrap(),
                Some("type=attachment"),
                5,
                false,
                dir,
                super::ConfluenceFetchOptions {
                    include_attachments,
                    max_attachment_bytes,
                    ..Default::default()
                },
            )
        })
    }

    #[tokio::test]
    async fn attachments_are_not_downloaded_unless_enabled() {
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, Some(9)).await;
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), false, None).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn attachments_with_a_skipped_extension_are_never_requested() {
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, Some(9)).await;
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = with_confluence_token(|| {
            super::download_pages_to_dir_with_options(
                Url::parse(&server.uri()).unwrap(),
                Some("type=attachment"),
                5,
                false,
                dir.path(),
                super::ConfluenceFetchOptions {
                    include_attachments: true,
                    path_selection: crate::path_selection::PathSelection {
                        exclude_extensions: vec![".PDF".into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
        })
        .unwrap();

        // The attachment's metadata is still exported; only its file is left alone.
        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn attachments_follow_the_media_redirect_without_sending_credentials() {
        let media = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/media/file"))
            .respond_with(|request: &wiremock::Request| {
                if request.headers.contains_key("authorization") {
                    return ResponseTemplate::new(400);
                }
                ResponseTemplate::new(200).set_body_bytes(b"pdf-bytes".to_vec())
            })
            .expect(1)
            .mount(&media)
            .await;
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, Some(9)).await;
        let location = format!("{}/media/file", media.uri());
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(move |request: &wiremock::Request| {
                let bearer = request.headers.get("authorization").and_then(|v| v.to_str().ok());
                if bearer != Some("Bearer test-token") {
                    return ResponseTemplate::new(401);
                }
                ResponseTemplate::new(302).insert_header("location", location.as_str())
            })
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), true, None).unwrap();

        assert_eq!(paths.len(), 2);
        assert!(paths[1].0.ends_with("0-att9-report.pdf"));
        assert_eq!(std::fs::read(&paths[1].0).unwrap(), b"pdf-bytes");
        assert_eq!(
            paths[1].1,
            format!("{}/pages/viewpageattachments.action?pageId=1", server.uri())
        );
    }

    #[test]
    fn validate_attachment_redirect_target_blocks_private_and_metadata_ips() {
        let origin =
            Url::parse("https://confluence.example.com/wiki/rest/api/content").unwrap().origin();
        for blocked in [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8080/internal",
            "https://10.0.0.1/secret",
            "https://[::1]/internal",
            "https://user:pass@media.example.com/file",
            "http://media.example.com/downgraded",
        ] {
            let target = Url::parse(blocked).unwrap();
            assert!(
                super::validate_attachment_redirect_target(&origin, &target, true).is_err(),
                "expected {blocked} to be rejected"
            );
        }

        // Metadata IP is also blocked even when the configured Confluence origin is loopback.
        let loopback_origin = Url::parse("http://127.0.0.1:9000/wiki").unwrap().origin();
        let metadata = Url::parse("http://169.254.169.254/latest/meta-data/").unwrap();
        assert!(
            super::validate_attachment_redirect_target(&loopback_origin, &metadata, false).is_err()
        );
    }

    #[tokio::test]
    async fn attachments_over_the_size_limit_are_skipped_without_a_request() {
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, Some(10)).await;
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), true, Some(5)).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn attachments_larger_than_announced_leave_no_file() {
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, None).await;
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 10]))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), true, Some(5)).unwrap();

        assert_eq!(paths.len(), 1);
        assert!(!dir.path().join("0-att9-report.pdf").exists());
    }

    #[tokio::test]
    async fn attachment_links_to_other_hosts_are_not_followed() {
        for download in ["https://evil.example/x", "//evil.example/x", "no-leading-slash"] {
            let server = MockServer::start().await;
            mount_attachment_search(&server, download, Some(1)).await;
            let dir = tempfile::tempdir().unwrap();

            let paths = download_attachments_with(&server.uri(), dir.path(), true, None).unwrap();

            assert_eq!(paths.len(), 1, "{download}");
        }
    }

    #[tokio::test]
    async fn a_failed_attachment_download_is_skipped_and_leaves_no_file() {
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, None).await;
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), true, None).unwrap();

        assert_eq!(paths.len(), 1);
        assert!(!dir.path().join("0-att9-report.pdf").exists());
    }

    #[tokio::test]
    async fn attachment_redirect_loops_are_bounded() {
        let server = MockServer::start().await;
        mount_attachment_search(&server, DOWNLOAD, None).await;
        let location = format!("{}{DOWNLOAD}", server.uri());
        Mock::given(method("GET"))
            .and(path(DOWNLOAD))
            .respond_with(ResponseTemplate::new(302).insert_header("location", location.as_str()))
            .expect(super::MAX_ATTACHMENT_REDIRECTS as u64 + 1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), true, None).unwrap();

        assert_eq!(paths.len(), 1);
    }

    #[tokio::test]
    async fn the_gateway_links_use_the_browser_address_but_downloads_stay_on_the_api() {
        let prefix = "/ex/confluence/abc/wiki";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/rest/api/content/search")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{
                    "id": "att9",
                    "type": "attachment",
                    "title": "report.pdf",
                    "extensions": {"fileSize": 9},
                    "_links": {
                        "webui": "/pages/viewpageattachments.action?pageId=1",
                        "download": DOWNLOAD
                    }
                }],
                "_links": {"base": "https://example.atlassian.net/wiki"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{prefix}{DOWNLOAD}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pdf-bytes".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths =
            download_attachments_with(&format!("{}{prefix}", server.uri()), dir.path(), true, None)
                .unwrap();

        assert_eq!(paths.len(), 2);
        for (_, link) in &paths {
            assert_eq!(
                link,
                "https://example.atlassian.net/wiki/pages/viewpageattachments.action?pageId=1"
            );
        }
        assert_eq!(std::fs::read(&paths[1].0).unwrap(), b"pdf-bytes");
    }

    #[tokio::test]
    async fn links_keep_the_url_address_outside_the_gateway() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"id": "42", "title": "Runbook", "_links": {"webui": "/pages/42"}}],
                "_links": {"base": "https://internal.example/confluence"}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), false).unwrap();

        assert_eq!(paths[0].1, format!("{}/pages/42", server.uri()));
    }

    #[test]
    fn only_a_plain_http_address_is_used_as_the_browser_base() {
        assert_eq!(
            super::browsable_base(Some("https://example.atlassian.net/wiki/")).as_deref(),
            Some("https://example.atlassian.net/wiki")
        );
        for rejected in [
            None,
            Some("javascript:alert(1)"),
            Some("ftp://example.com/wiki"),
            Some("/wiki"),
            Some("https://example.com/wiki?x=1"),
            Some("https://example.com/wiki#frag"),
            Some("https://"),
        ] {
            assert_eq!(super::browsable_base(rejected), None, "{rejected:?}");
        }
    }

    #[tokio::test]
    async fn the_upload_comment_of_an_attachment_is_exported() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "att1", "type": "attachment", "title": "a.txt",
                     "extensions": {"fileSize": 3, "comment": "upload note"},
                     "_links": {"webui": "/pages/1"}},
                    {"id": "att2", "type": "attachment", "title": "b.txt",
                     "extensions": {"fileSize": 3, "comment": ""},
                     "_links": {"webui": "/pages/1"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), false, None).unwrap();

        let with_comment = std::fs::read_to_string(&paths[0].0).unwrap();
        assert!(with_comment.contains("upload note"));
        let without = std::fs::read_to_string(&paths[1].0).unwrap();
        assert!(!without.contains("extensions"));
    }

    #[tokio::test]
    async fn version_messages_are_exported_when_present() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        let mut noted = version(2, "earlier");
        noted["message"] = json!("rotated the key");
        let mut blank = version(1, "first");
        blank["message"] = json!(" ");
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [version(3, "current"), noted, blank],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        let second = std::fs::read_to_string(&paths[1].0).unwrap();
        assert!(second.contains("rotated the key"));
        let first = std::fs::read_to_string(&paths[3].0).unwrap();
        assert!(!first.contains("message"));
    }

    fn file_named(paths: &[(std::path::PathBuf, String)], suffix: &str) -> Option<String> {
        paths
            .iter()
            .find(|(file, _)| file.to_string_lossy().ends_with(suffix))
            .map(|(file, _)| std::fs::read_to_string(file).unwrap())
    }

    #[tokio::test]
    async fn the_note_of_the_latest_version_is_scanned_without_repeating_its_body() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        let mut latest = version(3, "body of the current version");
        latest["message"] = json!("latest edit note");
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [latest, version(2, "earlier body")],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        let note = file_named(&paths, ".v3.json").expect("the latest version is exported");
        assert!(note.contains("latest edit note"));
        assert!(!note.contains("body of the current version"));
        assert!(file_named(&paths, ".v2.json").unwrap().contains("earlier body"));
    }

    #[tokio::test]
    async fn the_note_of_a_page_with_one_version_is_scanned() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        let mut only = version(1, "the body");
        only["message"] = json!("only edit note");
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"results": [only], "_links": {}})),
            )
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        assert!(file_named(&paths, ".v1.json").unwrap().contains("only edit note"));
    }

    #[tokio::test]
    async fn version_notes_are_also_exported_unescaped() {
        let server = MockServer::start().await;
        mount_search(&server, "").await;
        let note = r#"{"type": "service_account", "client_email": "svc@example.test"}"#;
        let mut noted = version(2, "earlier");
        noted["message"] = json!(note);
        let mut plain = version(1, "first");
        plain["message"] = json!("nothing to escape");
        Mock::given(method("GET"))
            .and(path("/api/v2/pages/42/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [version(3, "current"), noted, plain],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), true).unwrap();

        assert!(file_named(&paths, ".v2.json").unwrap().contains(r#"\"service_account\""#));
        assert_eq!(file_named(&paths, ".v2.message.txt").as_deref(), Some(note));
        let (_, link) =
            paths.iter().find(|(f, _)| f.to_string_lossy().ends_with(".v2.message.txt")).unwrap();
        assert!(link.ends_with("pageVersion=2"), "{link}");
        assert!(file_named(&paths, ".v1.message.txt").is_none());
    }

    #[tokio::test]
    async fn an_upload_comment_that_json_escapes_is_also_exported_unescaped() {
        let server = MockServer::start().await;
        let note = r#"{"type": "service_account", "client_email": "svc@example.test"}"#;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "att1", "type": "attachment", "title": "a.txt",
                     "extensions": {"fileSize": 3, "comment": note},
                     "_links": {"webui": "/pages/1"}},
                    {"id": "att2", "type": "attachment", "title": "b.txt",
                     "extensions": {"fileSize": 3, "comment": "plain note"},
                     "_links": {"webui": "/pages/2"}}
                ],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_attachments_with(&server.uri(), dir.path(), false, None).unwrap();

        assert_eq!(file_named(&paths, "-att1.upload-comment.txt").as_deref(), Some(note));
        let (_, link) = paths
            .iter()
            .find(|(f, _)| f.to_string_lossy().ends_with("-att1.upload-comment.txt"))
            .unwrap();
        assert!(link.ends_with("/pages/1"), "{link}");
        assert!(file_named(&paths, "-att2.upload-comment.txt").is_none());
    }

    #[tokio::test]
    async fn attachment_redirects_share_the_original_retry_budget() {
        let server = MockServer::start().await;
        let limited = ResponseTemplate::new(429).insert_header("retry-after", "0");
        Mock::given(path("/attachment"))
            .respond_with(limited.clone())
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path("/attachment"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/media"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/media")).respond_with(limited).expect(2).mount(&server).await;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("file");
        let attachment_url = Url::parse(&format!("{}/attachment", server.uri())).unwrap();
        let error = super::download_attachment_with_retry(
            &super::build_download_client(false, &attachment_url).unwrap(),
            &super::ConfluenceAuth { user: None, token: "test".into() },
            &attachment_url,
            &dest,
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("429"), "{error:#}");
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn complete_but_invalid_json_is_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{"))
            .expect(1)
            .mount(&server)
            .await;
        let error = with_confluence_token(|| {
            search_pages(Url::parse(&server.uri()).unwrap(), "type=page", 10, false)
        })
        .unwrap_err();
        assert!(error.to_string().contains("Failed to parse Confluence response"));
    }

    #[tokio::test]
    async fn a_gateway_error_or_dropped_connection_is_retried() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let client = super::build_client(false).unwrap();
        let auth = super::ConfluenceAuth { user: None, token: "test".into() };

        let response: serde_json::Value = super::confluence_get_value(
            &client,
            &auth,
            Url::parse(&format!("{}/x", server.uri())).unwrap(),
        )
        .unwrap();
        assert_eq!(response, json!({}));

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            drop(listener.accept().await.unwrap());
            // The following GET succeeds at the HTTP level but loses the JSON body.
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{").await.unwrap();
            drop(stream);
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut request).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                .await
                .unwrap();
        });
        let url = Url::parse(&format!("http://{address}/x")).unwrap();
        let response: serde_json::Value =
            tokio::task::spawn_blocking(move || super::confluence_get_value(&client, &auth, url))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(response, json!({}));
    }

    #[test]
    fn attachment_names_keep_the_leading_dot_of_a_dotfile() {
        assert_eq!(super::attachment_file_name(0, "att9", ".env"), "0-att9-.env");
        assert_eq!(super::attachment_file_name(0, "att9", "..env"), "0-att9-env");
        assert_eq!(super::attachment_file_name(0, "att9", "name. "), "0-att9-name");
        let selection = crate::path_selection::PathSelection {
            include_extensions: vec!["env".into()],
            ..Default::default()
        };
        assert!(selection.matches(&super::attachment_file_name(0, "att9", ".env")));
    }

    #[test]
    fn many_ampersands_without_a_semicolon_are_converted_in_linear_time() {
        let text = "&".repeat(1 << 20);
        let started = std::time::Instant::now();

        let mut out = String::new();
        super::push_decoded(&mut out, &text);

        assert_eq!(out, text);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn attachment_names_cannot_escape_their_directory() {
        for title in
            ["..", ".", "...", "../..", "..\\x", "a/../b", ". .", "/etc/passwd", "C:\\x", ".../x"]
        {
            let name = super::attachment_file_name(1, "att9", title);

            assert!(name.starts_with("1-att9-"), "{title:?} -> {name:?}");
            assert!(!name.contains(['/', '\\', ':']), "{title:?} -> {name:?}");
            assert!(!name.ends_with(['.', ' ']), "{title:?} -> {name:?}");
        }
    }

    #[test]
    fn malformed_bodies_are_converted_in_linear_time() {
        for unit in ["<", "<a \"", "<a '", "<![CDATA[", "<!--", "&#", "&#x", "&amp", "<p>&", "</"] {
            let text = unit.repeat(1 << 18);
            let started = std::time::Instant::now();

            let _ = super::storage_to_text(&text);

            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{unit:?}: {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn long_attachment_titles_keep_their_extension() {
        let title = format!("{}.pdf", "a".repeat(300));

        let name = super::attachment_file_name(3, "att9", &title);

        assert!(name.starts_with("3-att9-"));
        assert!(name.ends_with(".pdf"));
        assert!(name.len() < 160);
        assert_eq!(super::attachment_file_name(0, "att9", "../x"), "0-att9-_x");
        assert_eq!(super::attachment_file_name(0, "att9", "a\u{202e}b.txt"), "0-att9-a_b.txt");
    }

    #[test]
    fn storage_text_drops_tags_and_decodes_entities() {
        let text = super::storage_to_text(
            "<p>pass &amp; word &lt;x&gt; &quot;q&quot; &#65;&#x42;&nbsp;z</p>",
        );

        assert_eq!(text, "pass & word <x> \"q\" AB z\n");
    }

    #[test]
    fn storage_text_keeps_cdata_as_written() {
        let text = super::storage_to_text(
            "<ac:structured-macro ac:name=\"code\"><ac:plain-text-body><![CDATA[a<b>&amp;c]]></ac:plain-text-body></ac:structured-macro>",
        );

        assert_eq!(text, "a<b>&amp;c\n");
    }

    #[test]
    fn storage_text_ignores_angle_brackets_inside_quoted_attributes() {
        let text = super::storage_to_text("<a href=\"https://x/?a>b\" title='>'>link</a>");

        assert_eq!(text, "link");
    }

    #[test]
    fn storage_text_separates_blocks_and_skips_comments() {
        assert_eq!(super::storage_to_text("<p>a</p><p>b</p>"), "a\nb\n");
        assert_eq!(super::storage_to_text("x<!-- hidden -->y"), "xy");
        assert_eq!(super::storage_to_text("one<br/>two<h2>three</h2>"), "one\ntwo\nthree\n");
    }

    #[test]
    fn storage_text_keeps_unknown_entities_and_survives_broken_markup() {
        assert_eq!(super::storage_to_text("R&D &unknown; &"), "R&D &unknown; &");
        assert_eq!(super::storage_to_text("a<b"), "a");
        assert_eq!(super::storage_to_text("é&amp;ü<![CDATA[open"), "é&üopen");
    }

    #[tokio::test]
    async fn page_bodies_are_also_written_as_plain_text() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/content/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{
                    "id": "42",
                    "title": "Runbook",
                    "body": {"storage": {"value": "<p>token=\"a&amp;b\\c\"</p>"}},
                    "_links": {"webui": "/pages/42"}
                }],
                "_links": {}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_versions(&server.uri(), dir.path(), false).unwrap();

        assert_eq!(paths.len(), 2);
        assert!(paths[0].0.ends_with("0-42.json"));
        assert!(paths[1].0.ends_with("0-42.txt"));
        assert_eq!(paths[1].1, paths[0].1);
        assert_eq!(std::fs::read_to_string(&paths[1].0).unwrap(), "token=\"a&b\\c\"\n");
        assert!(std::fs::read_to_string(&paths[0].0).unwrap().contains("a&amp;b"));
    }

    async fn mount_database_search(server: &MockServer, prefix: &str) {
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/rest/api/content/search")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "5", "type": "database", "title": "Accounts",
                     "_links": {"webui": "/spaces/S/database/5"}},
                    {"id": "6", "type": "page", "title": "Page", "_links": {"webui": "/pages/6"}}
                ],
                "_links": {}
            })))
            .mount(server)
            .await;
    }

    fn download_with_databases(
        base: &str,
        dir: &std::path::Path,
        include_databases: bool,
    ) -> anyhow::Result<Vec<(std::path::PathBuf, String)>> {
        with_confluence_token(|| {
            super::download_pages_to_dir_with_options(
                Url::parse(base).unwrap(),
                Some("type=database"),
                5,
                false,
                dir,
                super::ConfluenceFetchOptions { include_databases, ..Default::default() },
            )
        })
    }

    #[tokio::test]
    async fn databases_are_not_read_unless_enabled() {
        let server = MockServer::start().await;
        mount_database_search(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/databases/5/entries"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_databases(&server.uri(), dir.path(), false).unwrap();

        assert_eq!(paths.len(), 2);
    }

    #[tokio::test]
    async fn include_databases_exports_the_rows_as_json_and_text() {
        let server = MockServer::start().await;
        mount_database_search(&server, "/wiki").await;
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/databases/5/fields"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"id": "f1", "name": "Password", "type": "text"}],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/databases/5/entries"))
            .and(query_param_is_missing("cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"id": "e1", "values": {"f1": {"type": "text", "plain": "a\"b\\c"}}}],
                "_links": {"next": "/wiki/api/v2/databases/5/entries?limit=100&cursor=abc"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/databases/5/entries"))
            .and(query_param("cursor", "abc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    {"id": "e2", "values": {"f1": {"type": "text", "plain": null},
                                            "f2": {"type": "select", "value": null}}},
                    {"id": "e3", "values": {"f9": {"type": "text", "plain": "unnamed"}}}
                ],
                "_links": {}
            })))
            .expect(1)
            .mount(&server)
            .await;
        // The page in the same result list is not a database.
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/databases/6/entries"))
            .respond_with(ResponseTemplate::new(404))
            .expect(0)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths =
            download_with_databases(&format!("{}/wiki", server.uri()), dir.path(), true).unwrap();

        let names: Vec<_> = paths
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0-5.json", "1-6.json", "0-5.rows.json", "0-5.rows.txt"]);
        let link = format!("{}/wiki/spaces/S/database/5", server.uri());
        assert_eq!(paths[2].1, link);
        assert_eq!(paths[3].1, link);
        let rows: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&paths[2].0).unwrap()).unwrap();
        assert_eq!(rows["title"], "Accounts");
        assert_eq!(rows["fields"][0]["name"], "Password");
        assert_eq!(rows["entries"].as_array().unwrap().len(), 3);
        assert_eq!(
            std::fs::read_to_string(&paths[3].0).unwrap(),
            "Password: a\"b\\c\n\nf9: unnamed\n\n"
        );
    }

    #[tokio::test]
    async fn a_database_that_cannot_be_read_does_not_stop_the_scan() {
        let server = MockServer::start().await;
        mount_database_search(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/databases/5/fields"))
            .respond_with(ResponseTemplate::new(413))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();

        let paths = download_with_databases(&server.uri(), dir.path(), true).unwrap();

        // Only the search results remain; no rows were written.
        assert_eq!(paths.len(), 2);
    }
}
