use std::{net::IpAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use kingfisher_scanner::validation::{SsrfSafeResolver, check_url_resolvable};
use reqwest::{Client, Url, header};
use serde::Deserialize;
use tracing::debug;

use crate::validation::GLOBAL_USER_AGENT;

pub(super) const LAST_USED_SOURCE: &str = "JFrog Access token activity";
const CLIENT_TIMEOUT: Duration = Duration::from_secs(20);
const ACTIVITY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct TokenUsage {
    last_used: Option<i64>,
}

pub(super) fn is_loopback_http(url: &Url) -> bool {
    if url.scheme() != "http" {
        return false;
    }
    match url.host_str().map(|host| host.trim_end_matches('.')) {
        Some(host) if host.eq_ignore_ascii_case("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

/// Validate a JFrog instance URL before sending any bearer token to it.
///
/// Requires `https://`, rejects userinfo/query/fragment components, and enforces the
/// SSRF IP policy. Plain `http://` is only accepted for loopback addresses when
/// `allow_internal_ips` is explicitly enabled (for local test servers).
pub(super) async fn validate_instance_url(base_url: &str, allow_internal_ips: bool) -> Result<Url> {
    let trimmed = base_url.trim();
    ensure!(!trimmed.is_empty(), "JFrog instance URL must not be empty");
    let url = Url::parse(trimmed).context("Invalid JFrog instance URL")?;
    ensure!(
        url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Invalid JFrog instance URL"
    );
    let scheme_allowed = url.scheme() == "https" || (allow_internal_ips && is_loopback_http(&url));
    ensure!(scheme_allowed, "JFrog instance URL must use https://");
    check_url_resolvable(&url, allow_internal_ips)
        .await
        .map_err(|err| anyhow!("Blocked JFrog instance URL: {err}"))?;
    Ok(url)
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
    let mut builder = Client::builder()
        .user_agent(GLOBAL_USER_AGENT.as_str())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CLIENT_TIMEOUT);
    if !allow_internal_ips {
        builder = builder.dns_resolver(Arc::new(SsrfSafeResolver::new(false)));
    }
    if loopback_http {
        builder = builder.no_proxy();
    }
    builder.build().context("Could not build JFrog HTTP client")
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
    let usage = response.json::<TokenUsage>().await.context("Invalid JFrog token activity JSON")?;

    Ok(usage
        .last_used
        .filter(|seconds| *seconds > 0)
        .and_then(|seconds| DateTime::<Utc>::from_timestamp(seconds, 0))
        .map(|date| date.to_rfc3339_opts(SecondsFormat::Secs, true)))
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
