use anyhow::{Context, Result, anyhow};
use kingfisher_core::url::Url;
use kingfisher_scanner::validation::{
    http_client::{self, Client},
    limits::{NetworkLimits, ResourceConnectTimeout, ResourceTimeout},
};
use log::warn;
use serde::Serialize;
use serde_json::Value;
use std::{io::Write, path::PathBuf, time::Duration};

#[derive(Debug, Serialize)]
pub struct SlackMessage {
    pub permalink: String,
    pub text: Option<String>,
    pub ts: String,
    pub channel: SlackChannel,
}
#[derive(Debug, Serialize)]
pub struct SlackChannel {
    pub id: String,
    pub name: Option<String>,
}

#[derive(Debug)]
struct SlackPagination {
    page: Option<u32>,
    page_count: Option<u32>,
}

#[derive(Debug)]
pub struct SlackFile {
    pub id: String,
    pub name: Option<String>,
    pub title: Option<String>,
    pub permalink: Option<String>,
    pub url_private: Option<String>,
    pub url_private_download: Option<String>,
}

fn parse_slack_pagination(v: &Value) -> Option<SlackPagination> {
    let p = v.get("pagination")?.as_object()?;
    Some(SlackPagination {
        page: p.get("page").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()),
        page_count: p.get("page_count").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()),
    })
}

fn parse_slack_message(v: &Value) -> Result<SlackMessage> {
    let channel = v.get("channel").ok_or_else(|| anyhow!("missing field `channel`"))?;
    Ok(SlackMessage {
        permalink: crate::util::json_val::str_req(v, "permalink")?,
        text: crate::util::json_val::str_opt(v, "text"),
        ts: crate::util::json_val::str_req(v, "ts")?,
        channel: SlackChannel {
            id: crate::util::json_val::str_req(channel, "id")?,
            name: crate::util::json_val::str_opt(channel, "name"),
        },
    })
}

fn parse_slack_file(v: &Value) -> Result<SlackFile> {
    Ok(SlackFile {
        id: crate::util::json_val::str_req(v, "id")?,
        name: crate::util::json_val::str_opt(v, "name"),
        title: crate::util::json_val::str_opt(v, "title"),
        permalink: crate::util::json_val::str_opt(v, "permalink"),
        url_private: crate::util::json_val::str_opt(v, "url_private"),
        url_private_download: crate::util::json_val::str_opt(v, "url_private_download"),
    })
}

type SlackFileSearchPage = (Vec<SlackFile>, Option<SlackPagination>);

fn parse_slack_file_search_response(
    bytes: &[u8],
) -> Result<(bool, Option<String>, Option<SlackFileSearchPage>)> {
    let body = crate::util::json_val::parse_slice(bytes)?;
    let ok = crate::util::json_val::bool_opt(&body, "ok")
        .ok_or_else(|| anyhow!("missing field `ok`"))?;
    let error = crate::util::json_val::str_opt(&body, "error");
    let files = match body.get("files").filter(|v| !v.is_null()) {
        Some(f) => {
            let matches_arr = f
                .get("matches")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("missing field `matches`"))?;
            let mut matches = Vec::with_capacity(matches_arr.len());
            for item in matches_arr {
                matches.push(parse_slack_file(item)?);
            }
            Some((matches, parse_slack_pagination(f)))
        }
        None => None,
    };
    Ok((ok, error, files))
}

fn next_slack_page(pagination: Option<&SlackPagination>, current_page: u32) -> Option<u32> {
    let pagination = pagination?;
    let page_count = pagination.page_count?;
    let next_page = pagination.page.unwrap_or(current_page).saturating_add(1);
    (next_page <= page_count).then_some(next_page)
}

fn slack_file_permalink(file: &SlackFile) -> Option<String> {
    file.permalink.as_ref().filter(|permalink| !permalink.trim().is_empty()).cloned()
}

fn slack_token() -> Result<String> {
    std::env::var("KF_SLACK_TOKEN").context("KF_SLACK_TOKEN environment variable must be set")
}

fn slack_client(ignore_certs: bool) -> Result<Client> {
    Client::builder()
        .danger_accept_invalid_certs(ignore_certs)
        .redirect(http_client::redirect::Policy::none())
        .resource_connect_timeout(Duration::from_secs(30))
        .resource_timeout(Duration::from_secs(30))
        .build()
        .context("Failed to build HTTP client")
}

fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().zip(b.host_str()).is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_trusted_slack_download_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    ["slack.com", "slack-files.com", "slack-edge.com"].iter().any(|domain| {
        host.eq_ignore_ascii_case(domain)
            || (host.len() > domain.len()
                && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain)
                && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
    })
}

fn is_allowed_slack_download_url(api_url: &Url, download_url: &Url) -> bool {
    if !download_url.has_host()
        || !download_url.username().is_empty()
        || download_url.password().is_some()
    {
        return false;
    }
    if is_same_origin(api_url, download_url) {
        return true;
    }
    download_url.scheme() == "https"
        && download_url.host_str().is_some_and(is_trusted_slack_download_host)
}

fn slack_download_client(api_url: &Url, ignore_certs: bool) -> Result<Client> {
    let expected_api = api_url.clone();
    let mut builder = Client::builder()
        .danger_accept_invalid_certs(ignore_certs)
        .resource_connect_timeout(Duration::from_secs(30))
        .redirect(http_client::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.stop();
            }
            let target = attempt.url();
            if is_allowed_slack_download_url(&expected_api, target) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }));
    if !NetworkLimits::current().no_timeouts {
        builder = builder.read_timeout(Duration::from_secs(60));
    }
    builder.build().context("Failed to build Slack download HTTP client")
}

fn slack_api_error(error: Option<String>) -> anyhow::Error {
    let error = error.unwrap_or_else(|| "unknown".to_string());
    match error.as_str() {
        "not_allowed_token_type" => anyhow::anyhow!(
            "Slack API error: not_allowed_token_type - use a user token with the `search:read` \
             scope"
        ),
        "missing_scope" => anyhow::anyhow!(
            "Slack API error: missing_scope - Slack search requires `search:read` and file \
             downloads require `files:read`"
        ),
        _ => anyhow::anyhow!("Slack API error: {error}"),
    }
}

pub fn search_messages(
    api_url: Url,
    query: &str,
    max_results: usize,
    ignore_certs: bool,
) -> Result<Vec<SlackMessage>> {
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
        && max_results == 0
    {
        return Ok(Vec::new());
    }

    let token = slack_token()?;
    let client = slack_client(ignore_certs)?;
    let mut page = 1u32;
    let mut messages = Vec::new();

    loop {
        let url = api_url.join("search.messages").context("Failed to build Slack API URL")?;

        let resp = client
            .get(url)
            .bearer_auth(&token)
            .query(&[("query", query), ("count", "100"), ("page", &page.to_string())])
            .send()
            .context("Failed to send Slack request")?;

        let body = crate::util::json_val::parse_slice(
            &crate::util::read_response_bytes(resp).context("Failed to parse Slack response")?,
        )
        .context("Failed to parse Slack response")?;

        let ok = crate::util::json_val::bool_opt(&body, "ok")
            .ok_or_else(|| anyhow!("missing field `ok`"))
            .context("Failed to parse Slack response")?;
        if !ok {
            return Err(slack_api_error(crate::util::json_val::str_opt(&body, "error")));
        }

        let Some(msgs) = body.get("messages").filter(|v| !v.is_null()) else {
            break;
        };
        let matches_arr = msgs
            .get("matches")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing field `matches`"))
            .context("Failed to parse Slack response")?;
        for item in matches_arr {
            messages.push(parse_slack_message(item).context("Failed to parse Slack response")?);
            if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
                && messages.len() >= max_results
            {
                return Ok(messages);
            }
        }
        let pagination = parse_slack_pagination(msgs);
        let Some(next_page) = next_slack_page(pagination.as_ref(), page) else {
            break;
        };
        page = next_page;
    }

    Ok(messages)
}

pub fn search_files(
    api_url: Url,
    query: &str,
    max_results: usize,
    ignore_certs: bool,
) -> Result<Vec<SlackFile>> {
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
        && max_results == 0
    {
        return Ok(Vec::new());
    }

    let token = slack_token()?;
    let client = slack_client(ignore_certs)?;
    let mut page = 1u32;
    let mut files = Vec::new();

    loop {
        let url = api_url.join("search.files").context("Failed to build Slack API URL")?;

        let resp = client
            .get(url)
            .bearer_auth(&token)
            .query(&[("query", query), ("count", "100"), ("page", &page.to_string())])
            .send()
            .context("Failed to send Slack file search request")?;

        let (ok, error, file_results) = parse_slack_file_search_response(
            &crate::util::read_response_bytes(resp)
                .context("Failed to parse Slack file search response")?,
        )
        .context("Failed to parse Slack file search response")?;

        if !ok {
            return Err(slack_api_error(error));
        }

        let Some((matches, pagination)) = file_results else {
            break;
        };
        for file in matches {
            files.push(file);
            if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
                && files.len() >= max_results
            {
                return Ok(files);
            }
        }
        let Some(next_page) = next_slack_page(pagination.as_ref(), page) else {
            break;
        };
        page = next_page;
    }

    Ok(files)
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

    let trimmed = sanitized.trim_matches([' ', '.']);
    if trimmed.is_empty() { "file".to_string() } else { trimmed.to_string() }
}

pub fn download_messages_to_dir(
    api_url: Url,
    query: &str,
    max_results: usize,
    ignore_certs: bool,
    output_dir: &PathBuf,
) -> Result<Vec<(PathBuf, String)>> {
    std::fs::create_dir_all(output_dir)?;
    let messages = search_messages(api_url, query, max_results, ignore_certs)?;
    let mut paths = Vec::new();
    for msg in messages {
        let channel_id = sanitize_filename_component(&msg.channel.id);
        let ts = sanitize_filename_component(&msg.ts.replace('.', "_"));
        let file = output_dir.join(format!("{}_{}.json", channel_id, ts));
        let payload = serde_json::json!({
            "permalink": msg.permalink,
            "text": msg.text,
            "ts": msg.ts,
            "channel": {
                "id": msg.channel.id,
                "name": msg.channel.name,
            },
        });
        std::fs::write(&file, serde_json::to_vec(&payload)?)?;
        paths.push((file, msg.permalink));
    }
    Ok(paths)
}

pub fn download_files_to_dir(
    api_url: Url,
    query: &str,
    max_results: usize,
    ignore_certs: bool,
    output_dir: &PathBuf,
    max_file_size: Option<u64>,
) -> Result<Vec<(PathBuf, String)>> {
    std::fs::create_dir_all(output_dir)?;
    let files = search_files(api_url.clone(), query, max_results, ignore_certs)?;
    let token = slack_token()?;
    let client = slack_download_client(&api_url, ignore_certs)?;
    let mut paths = Vec::new();

    for file in files {
        let Some(download_url) =
            file.url_private_download.as_deref().or(file.url_private.as_deref())
        else {
            warn!("Skipping Slack file {} because it has no downloadable URL", file.id);
            continue;
        };

        let Ok(parsed_download_url) = Url::parse(download_url) else {
            warn!("Skipping Slack file {} because its download URL is invalid", file.id);
            continue;
        };
        if !is_allowed_slack_download_url(&api_url, &parsed_download_url) {
            warn!(
                "Skipping Slack file {} because its download URL is not a trusted Slack HTTPS origin",
                file.id
            );
            continue;
        }

        let mut response = client
            .get(parsed_download_url)
            .bearer_auth(&token)
            .send()
            .map_err(http_client::Error::without_url)
            .with_context(|| format!("Failed to download Slack file {}", file.id))?
            .error_for_status()
            .map_err(http_client::Error::without_url)
            .with_context(|| {
                format!(
                    "Failed to download Slack file {}; ensure the token has the `files:read` scope",
                    file.id
                )
            })?;

        if !response.status().is_success() {
            warn!(
                "Skipping Slack file {} because download returned non-success status {}",
                file.id,
                response.status()
            );
            continue;
        }

        if let Some(limit) = max_file_size
            && let Some(content_length) = response.content_length()
            && content_length > limit
        {
            warn!(
                "Skipping Slack file {} because its download size is {} bytes, exceeding the \
                 max file size limit of {} bytes",
                file.id, content_length, limit
            );
            continue;
        }

        let original_name = file.name.as_deref().or(file.title.as_deref()).unwrap_or("file");
        let filename = format!(
            "{}_{}",
            sanitize_filename_component(&file.id),
            sanitize_filename_component(original_name)
        );
        let path = output_dir.join(filename);
        let exceeded_limit = (|| -> Result<Option<u64>> {
            let mut output = std::fs::File::create(&path).with_context(|| {
                format!("Failed to create Slack file download {}", path.display())
            })?;
            let mut downloaded = 0u64;
            while let Some(chunk) = response
                .chunk()
                .with_context(|| format!("Failed while downloading Slack file {}", file.id))?
            {
                let next_size = downloaded.saturating_add(chunk.len() as u64);
                if let Some(limit) = max_file_size
                    && next_size > limit
                {
                    drop(output);
                    let _ = std::fs::remove_file(&path);
                    return Ok(Some(limit));
                }
                output.write_all(&chunk).with_context(|| {
                    format!("Failed to write Slack file download {}", path.display())
                })?;
                downloaded = next_size;
            }
            output.flush().with_context(|| {
                format!("Failed to flush Slack file download {}", path.display())
            })?;
            Ok(None)
        })()?;

        if let Some(limit) = exceeded_limit {
            warn!(
                "Skipping Slack file {} because its streamed download exceeded the max file size \
                 limit of {} bytes",
                file.id, limit
            );
            continue;
        }

        if let Some(permalink) = slack_file_permalink(&file) {
            paths.push((path, permalink));
        }
    }

    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::{
        SlackFile, SlackPagination, download_files_to_dir, next_slack_page,
        sanitize_filename_component,
    };
    use bytes::Bytes;
    use futures_util::stream;
    use http::{Response, StatusCode, header};
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use kingfisher_core::url::Url;
    use parking_lot::Mutex;
    use std::{convert::Infallible, ffi::OsString};
    use tempfile::TempDir;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    static SLACK_TOKEN_ENV: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    fn with_slack_token<T>(f: impl FnOnce() -> T) -> T {
        let _lock = SLACK_TOKEN_ENV.lock();
        let _token = EnvVarGuard::set("KF_SLACK_TOKEN", "xoxp-test");
        f()
    }

    #[test]
    fn sanitize_filename_component_prevents_path_traversal() {
        assert_eq!(sanitize_filename_component("../../secrets.txt"), "_.._secrets.txt");
        assert_eq!(sanitize_filename_component(".."), "file");
        assert_eq!(sanitize_filename_component("a:b\\c"), "a_b_c");
    }

    #[test]
    fn next_slack_page_requires_pagination_metadata() {
        assert_eq!(next_slack_page(None, 1), None);
        assert_eq!(
            next_slack_page(Some(&SlackPagination { page: Some(1), page_count: None }), 1),
            None
        );
    }

    #[test]
    fn next_slack_page_advances_until_last_page() {
        assert_eq!(
            next_slack_page(Some(&SlackPagination { page: Some(1), page_count: Some(3) }), 1),
            Some(2)
        );
        assert_eq!(
            next_slack_page(Some(&SlackPagination { page: None, page_count: Some(3) }), 2),
            Some(3)
        );
        assert_eq!(
            next_slack_page(Some(&SlackPagination { page: Some(3), page_count: Some(3) }), 3),
            None
        );
    }

    #[test]
    fn slack_file_permalink_ignores_missing_or_blank_links() {
        let mut file = SlackFile {
            id: "F123".to_string(),
            name: Some("credentials.txt".to_string()),
            title: None,
            permalink: None,
            url_private: None,
            url_private_download: None,
        };
        assert_eq!(super::slack_file_permalink(&file), None);

        file.permalink = Some("   ".to_string());
        assert_eq!(super::slack_file_permalink(&file), None);

        file.permalink = Some("https://example.slack.com/files/U123/F123/credentials.txt".into());
        assert_eq!(
            super::slack_file_permalink(&file).as_deref(),
            Some("https://example.slack.com/files/U123/F123/credentials.txt")
        );
    }

    #[tokio::test]
    async fn download_files_to_dir_skips_file_when_content_length_exceeds_limit() {
        let server = MockServer::start().await;
        let file_response = serde_json::json!({
            "ok": true,
            "files": {
                "matches": [{
                    "id": "F123",
                    "name": "large.txt",
                    "title": "large.txt",
                    "permalink": "https://example.slack.com/files/F123/large.txt",
                    "url_private_download": format!("{}/files/F123/download", server.uri())
                }],
                "pagination": {"page": 1, "page_count": 1}
            }
        });

        Mock::given(method("GET"))
            .and(path("/search.files"))
            .respond_with(ResponseTemplate::new(200).set_body_json(file_response))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/files/F123/download"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", "31")
                    .set_body_string("this body should not be written"),
            )
            .mount(&server)
            .await;

        let output = TempDir::new().expect("create temp dir");
        let output_dir = output.path().to_path_buf();
        let paths = with_slack_token(|| {
            download_files_to_dir(
                Url::parse(&format!("{}/", server.uri())).expect("server URL"),
                "secret",
                1,
                false,
                &output_dir,
                Some(8),
            )
        })
        .expect("download should skip oversized file without failing");

        assert!(paths.is_empty());
        assert!(std::fs::read_dir(&output_dir).expect("read output dir").next().is_none());
    }

    #[tokio::test]
    async fn download_files_to_dir_removes_partial_file_when_stream_exceeds_limit() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind test server");
        let base_url = format!("http://{}/", listener.local_addr().expect("server addr"));
        let file_response = format!(
            r#"{{
                "ok": true,
                "files": {{
                    "matches": [{{
                        "id": "F456",
                        "name": "streamed.txt",
                        "title": "streamed.txt",
                        "permalink": "https://example.slack.com/files/F456/streamed.txt",
                        "url_private_download": "{base_url}files/F456/download"
                    }}],
                    "pagination": {{"page": 1, "page_count": 1}}
                }}
            }}"#
        );
        let file_response = Bytes::from(file_response);
        let server = crate::http_test_fixture::serve(listener, move |request| {
            let file_response = file_response.clone();
            async move {
                match request.uri().path() {
                    "/search.files" => Response::builder()
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(file_response).boxed()),
                    "/files/F456/download" => {
                        let chunks = stream::iter([b"12345", b"67890"].map(|chunk| {
                            Ok::<_, Infallible>(Frame::data(Bytes::from_static(chunk)))
                        }));
                        Response::builder().body(StreamBody::new(chunks).boxed())
                    }
                    _ => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::default().boxed()),
                }
                .expect("test HTTP response")
            }
        });

        let output = TempDir::new().expect("create temp dir");
        let output_dir = output.path().to_path_buf();
        let output_dir_for_call = output_dir.clone();
        let paths = tokio::task::spawn_blocking(move || {
            with_slack_token(|| {
                download_files_to_dir(
                    Url::parse(&base_url).expect("server URL"),
                    "secret",
                    1,
                    false,
                    &output_dir_for_call,
                    Some(8),
                )
            })
        })
        .await
        .expect("spawn_blocking should succeed")
        .expect("download should skip oversized stream without failing");
        server.abort();

        assert!(paths.is_empty());
        assert!(std::fs::read_dir(&output_dir).expect("read output dir").next().is_none());
    }

    #[tokio::test]
    async fn download_files_to_dir_refuses_to_send_bearer_token_to_untrusted_host() {
        let api_server = MockServer::start().await;
        let untrusted = MockServer::start().await;
        let file_response = serde_json::json!({
            "ok": true,
            "files": {
                "matches": [{
                    "id": "F789",
                    "name": "secret.txt",
                    "title": "secret.txt",
                    "permalink": "https://example.slack.com/files/F789/secret.txt",
                    "url_private_download": format!("{}/steal", untrusted.uri())
                }],
                "pagination": {"page": 1, "page_count": 1}
            }
        });
        Mock::given(method("GET"))
            .and(path("/search.files"))
            .respond_with(ResponseTemplate::new(200).set_body_json(file_response))
            .mount(&api_server)
            .await;

        let output = TempDir::new().expect("create temp dir");
        let output_dir = output.path().to_path_buf();
        let paths = with_slack_token(|| {
            download_files_to_dir(
                Url::parse(&format!("{}/", api_server.uri())).unwrap(),
                "secret",
                1,
                false,
                &output_dir,
                None,
            )
        })
        .unwrap();

        assert!(paths.is_empty());
        assert!(untrusted.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn download_files_to_dir_refuses_redirect_to_untrusted_host() {
        let api_server = MockServer::start().await;
        let untrusted = MockServer::start().await;
        let file_response = serde_json::json!({
            "ok": true,
            "files": {
                "matches": [{
                    "id": "F790",
                    "name": "secret.txt",
                    "title": "secret.txt",
                    "permalink": "https://example.slack.com/files/F790/secret.txt",
                    "url_private_download": format!("{}/files-pri/F790/download", api_server.uri())
                }],
                "pagination": {"page": 1, "page_count": 1}
            }
        });
        Mock::given(method("GET"))
            .and(path("/search.files"))
            .respond_with(ResponseTemplate::new(200).set_body_json(file_response))
            .mount(&api_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/files-pri/F790/download"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/steal", untrusted.uri())),
            )
            .mount(&api_server)
            .await;

        let output = TempDir::new().expect("create temp dir");
        let output_dir = output.path().to_path_buf();
        let paths = with_slack_token(|| {
            download_files_to_dir(
                Url::parse(&format!("{}/", api_server.uri())).unwrap(),
                "secret",
                1,
                false,
                &output_dir,
                None,
            )
        })
        .unwrap();

        assert!(paths.is_empty());
        assert!(untrusted.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn download_messages_to_dir_sanitizes_channel_id_and_timestamp() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search.messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "messages": {
                    "matches": [{
                        "permalink": "https://example.slack.com/archives/C1/p1",
                        "text": "hello",
                        "ts": "../1700.01",
                        "channel": { "id": "../../C123", "name": "general" }
                    }],
                    "pagination": {"page": 1, "page_count": 1}
                }
            })))
            .mount(&server)
            .await;

        let output = TempDir::new().unwrap();
        let output_dir = output.path().to_path_buf();
        let paths = with_slack_token(|| {
            super::download_messages_to_dir(
                Url::parse(&format!("{}/", server.uri())).unwrap(),
                "hello",
                1,
                false,
                &output_dir,
            )
        })
        .unwrap();

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0.parent(), Some(output_dir.as_path()));
    }
}
