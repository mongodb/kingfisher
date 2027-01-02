use anyhow::{Context, Result};
use kingfisher_core::url::Url;
use kingfisher_scanner::validation::{
    http_client::Client,
    limits::{ResourceConnectTimeout, ResourceTimeout},
};
use serde::Serialize;
use std::{path::PathBuf, time::Duration};

#[derive(Debug, Serialize)]
pub struct TeamsMessage {
    pub web_url: String,
    pub body_content: String,
    pub created_date_time: String,
    pub channel_id: Option<String>,
}

const PAGE_SIZE: usize = 25;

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
    if trimmed.is_empty() { "unknown".to_string() } else { trimmed.to_string() }
}

pub fn search_messages(
    api_url: Url,
    query: &str,
    max_results: usize,
    ignore_certs: bool,
) -> Result<Vec<TeamsMessage>> {
    if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
        && max_results == 0
    {
        return Ok(Vec::new());
    }

    let token = std::env::var("KF_TEAMS_TOKEN")
        .context("KF_TEAMS_TOKEN environment variable must be set")?;

    let client = Client::builder()
        .danger_accept_invalid_certs(ignore_certs)
        .resource_connect_timeout(Duration::from_secs(30))
        .resource_timeout(Duration::from_secs(30))
        .build()
        .context("Failed to build HTTP client")?;

    let mut from: usize = 0;
    let mut messages = Vec::new();

    loop {
        let url = api_url
            .join("v1.0/search/query")
            .context("Failed to build Microsoft Graph search URL")?;

        let body = serde_json::json!({
            "requests": [{
                "entityTypes": ["chatMessage"],
                "query": { "queryString": query },
                "from": from,
                "size": PAGE_SIZE
            }]
        });

        let resp = client
            .post(url)
            .bearer_auth(&token)
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .context("Failed to send Microsoft Graph search request")?;

        let status = resp.status();
        if !status.is_success() {
            let text =
                crate::util::read_response_text_prefix(resp, crate::util::ERROR_BODY_MAX_BYTES);
            return Err(anyhow::anyhow!("Microsoft Graph API error (HTTP {}): {}", status, text));
        }

        let search_resp = crate::util::json_val::parse_slice(
            &crate::util::read_response_bytes(resp)
                .context("Failed to parse Microsoft Graph search response")?,
        )
        .context("Failed to parse Microsoft Graph search response")?;

        let container = crate::util::json_val::arr(&search_resp, "value")
            .first()
            .and_then(|r| crate::util::json_val::arr(r, "hitsContainers").first());

        let Some(container) = container else {
            break;
        };

        let hits = crate::util::json_val::arr(container, "hits");
        if hits.is_empty() {
            break;
        }

        for hit in hits {
            let Some(resource) = hit.get("resource").filter(|v| v.is_object()) else {
                continue;
            };
            let web_url = crate::util::json_val::str_opt(resource, "webUrl").unwrap_or_default();
            let body_content = resource
                .get("body")
                .and_then(|b| crate::util::json_val::str_opt(b, "content"))
                .unwrap_or_default();
            let created_date_time =
                crate::util::json_val::str_opt(resource, "createdDateTime").unwrap_or_default();
            let channel_id = resource
                .get("channelIdentity")
                .and_then(|ci| crate::util::json_val::str_opt(ci, "channelId"));

            if web_url.is_empty() && body_content.is_empty() {
                continue;
            }

            messages.push(TeamsMessage { web_url, body_content, created_date_time, channel_id });

            if !kingfisher_scanner::validation::limits::NetworkLimits::current().unlimited_results
                && messages.len() >= max_results
            {
                return Ok(messages);
            }
        }

        let more =
            crate::util::json_val::bool_opt(container, "moreResultsAvailable").unwrap_or(false);
        if !more {
            break;
        }
        from += PAGE_SIZE;
    }

    Ok(messages)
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
    for (idx, msg) in messages.into_iter().enumerate() {
        let ts = sanitize_filename_component(&msg.created_date_time.replace([':', '.', '-'], "_"));
        let chan = sanitize_filename_component(msg.channel_id.as_deref().unwrap_or("unknown"));
        let file = output_dir.join(format!("{}_{}_{}.json", chan, ts, idx));
        let payload = serde_json::json!({
            "web_url": msg.web_url,
            "body_content": msg.body_content,
            "created_date_time": msg.created_date_time,
            "channel_id": msg.channel_id,
        });
        std::fs::write(&file, serde_json::to_vec(&payload)?)?;
        paths.push((file, msg.web_url));
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::{download_messages_to_dir, sanitize_filename_component, search_messages};
    use kingfisher_core::url::Url;
    use std::ffi::OsString;
    use tempfile::TempDir;
    use tokio::sync::Mutex;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    static TEAMS_TOKEN_ENV: Mutex<()> = Mutex::const_new(());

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

    #[test]
    fn sanitize_filename_component_replaces_windows_invalid_characters() {
        assert_eq!(sanitize_filename_component("19:abc/def\\ghi"), "19_abc_def_ghi");
        assert_eq!(sanitize_filename_component(".."), "unknown");
    }

    #[tokio::test]
    async fn search_messages_returns_empty_without_request_when_max_results_is_zero() {
        let server = MockServer::start().await;
        let _lock = TEAMS_TOKEN_ENV.lock().await;
        let _token = EnvVarGuard::set("KF_TEAMS_TOKEN", "test-token");

        let messages =
            search_messages(Url::parse(&format!("{}/", server.uri())).unwrap(), "secret", 0, false)
                .unwrap();

        assert!(messages.is_empty());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn download_messages_to_dir_sanitizes_timestamp_and_channel_id() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/search/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "hitsContainers": [{
                        "hits": [{
                            "resource": {
                                "webUrl": "https://teams.microsoft.com/l/message/1",
                                "body": { "content": "hello" },
                                "createdDateTime": "../../2026/01/01",
                                "channelIdentity": { "channelId": "../chan" }
                            }
                        }],
                        "moreResultsAvailable": false
                    }]
                }]
            })))
            .mount(&server)
            .await;

        let _lock = TEAMS_TOKEN_ENV.lock().await;
        let _token = EnvVarGuard::set("KF_TEAMS_TOKEN", "test-token");
        let dir = TempDir::new().unwrap();
        let output_dir = dir.path().to_path_buf();
        let paths = download_messages_to_dir(
            Url::parse(&format!("{}/", server.uri())).unwrap(),
            "hello",
            5,
            false,
            &output_dir,
        )
        .unwrap();

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0.parent(), Some(output_dir.as_path()));
    }
}
