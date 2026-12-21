use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use jiff::Timestamp;
use reqwest::{Client, Url, header};
use tracing::debug;

pub(super) const LAST_USED_SOURCE: &str = "JFrog Access token activity";
const CLIENT_TIMEOUT_SECS: u64 = 20;
const ACTIVITY_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn is_loopback_http(url: &Url) -> bool {
    super::is_loopback_http(url)
}

/// Validate a JFrog instance URL before sending any bearer token to it.
pub(super) async fn validate_instance_url(base_url: &str, allow_internal_ips: bool) -> Result<Url> {
    super::validate_https_instance_url("JFrog", base_url, allow_internal_ips).await
}

pub(super) fn endpoint_url(base_url: &Url, segments: &[&str]) -> Result<Url> {
    let mut url = base_url.clone();
    url.path_segments_mut()
        .map_err(|()| anyhow!("Invalid JFrog instance URL"))?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

/// Build a redirect-disabled, timeout-bounded HTTP client for JFrog access-map probes.
/// Attaches connect-time SSRF DNS filtering whenever `allow_internal_ips` is false.
pub(super) fn build_client(allow_internal_ips: bool, loopback_http: bool) -> Result<Client> {
    super::build_ssrf_http_client(
        "JFrog",
        Some(CLIENT_TIMEOUT_SECS),
        allow_internal_ips,
        loopback_http,
    )
}

/// Runs before the mapper's own requests so they cannot replace the timestamp being read.
pub(super) async fn fetch_token_last_used(
    client: &Client,
    token: &str,
    base_url: &Url,
) -> Option<String> {
    fetch_token_usage(client, token, base_url).await.unwrap_or_else(|err| {
        debug!("JFrog access-map: token activity unavailable: {err}");
        None
    })
}

async fn fetch_token_usage(client: &Client, token: &str, base_url: &Url) -> Result<Option<String>> {
    let url = endpoint_url(base_url, &["access", "api", "v1", "tokens", "me"])?;
    let response = client
        .get(url)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .timeout(ACTIVITY_TIMEOUT)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("JFrog token activity request failed")?;
    let status = response.status();
    ensure!(status.is_success(), "JFrog token activity lookup returned HTTP {status}");
    let bytes = super::read_bounded_response_bytes(
        response,
        super::MAX_ACCESS_MAP_RESPONSE_BYTES,
        "Invalid JFrog token activity JSON",
    )
    .await?;
    let v = super::parse_json_value(&bytes, "Invalid JFrog token activity JSON")?;

    Ok(super::json_i64(&v, "last_used")
        .filter(|seconds| *seconds > 0)
        .and_then(|seconds| Timestamp::from_second(seconds).ok())
        .map(crate::util::format_rfc3339_secs))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::super::{artifactory, xray};
    use super::LAST_USED_SOURCE;

    #[tokio::test]
    async fn both_jfrog_mappers_use_the_exact_token_activity() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/access/api/v1/tokens/me"))
            .and(header("authorization", "Bearer example-token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"last_used": 1704067200})),
            )
            .expect(2)
            .mount(&server)
            .await;
        for (route, response) in [
            ("/artifactory/api/security/current", json!({"name": "example"})),
            ("/artifactory/api/repositories", json!([])),
            ("/xray/api/v1/system/ping", json!({})),
            ("/xray/api/v1/binMgr/default/repos", json!([])),
            ("/xray/api/v1/policies", json!([])),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(response))
                .mount(&server)
                .await;
        }

        let artifactory = artifactory::map_access_from_token_and_url_with_policy(
            "example-token",
            &server.uri(),
            true,
        )
        .await
        .unwrap();
        let xray =
            xray::map_access_from_token_and_url_with_policy("example-token", &server.uri(), true)
                .await
                .unwrap();
        for result in [artifactory, xray] {
            assert_eq!(
                result.token_details.unwrap().last_used_at.as_deref(),
                Some("2024-01-01T00:00:00Z")
            );
            assert_eq!(
                result.provider_metadata.unwrap().credential_last_used_source.as_deref(),
                Some(LAST_USED_SOURCE)
            );
        }
    }

    #[tokio::test]
    async fn redirected_activity_lookup_preserves_the_access_map() {
        let server = MockServer::start().await;
        let destination = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/access/api/v1/tokens/me"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", destination.uri()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/artifactory/api/security/current"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "example"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/artifactory/api/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let result = artifactory::map_access_from_token_and_url_with_policy(
            "example-token",
            &server.uri(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(result.identity.id, "example");
        assert!(result.token_details.unwrap().last_used_at.is_none());
        assert!(result.provider_metadata.is_none());
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn jfrog_mappers_reject_non_https_private_and_userinfo_urls_by_default() {
        let server = MockServer::start().await;
        let cases = [
            server.uri(),
            "http://example.jfrog.io".to_string(),
            "https://127.0.0.1".to_string(),
            "https://169.254.169.254".to_string(),
            "https://user:pass@example.jfrog.io".to_string(), // kingfisher:ignore
            "https://example.jfrog.io?token=leak".to_string(),
            "https://example.jfrog.io#frag".to_string(),
        ];

        for bad_url in cases {
            assert!(
                artifactory::map_access_from_token_and_url("example-token", &bad_url)
                    .await
                    .is_err(),
                "artifactory should reject {bad_url}"
            );
            assert!(
                xray::map_access_from_token_and_url("example-token", &bad_url).await.is_err(),
                "xray should reject {bad_url}"
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn jfrog_mappers_do_not_follow_redirects_with_bearer_token() {
        let server = MockServer::start().await;
        let destination = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/access/api/v1/tokens/me"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", destination.uri()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/artifactory/api/security/current"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", destination.uri()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xray/api/v1/system/ping"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", destination.uri()))
            .mount(&server)
            .await;

        assert!(
            artifactory::map_access_from_token_and_url_with_policy(
                "secret-token",
                &server.uri(),
                true
            )
            .await
            .is_err()
        );
        let xray_err =
            xray::map_access_from_token_and_url_with_policy("secret-token", &server.uri(), true)
                .await
                .unwrap_err()
                .to_string();
        assert!(
            !xray_err.contains(&server.uri()),
            "xray error should not echo raw base URL: {xray_err}"
        );
        assert!(destination.received_requests().await.unwrap().is_empty());
    }
}
