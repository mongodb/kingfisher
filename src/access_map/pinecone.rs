use std::time::Duration;

use anyhow::{Context, Result};
use kingfisher_scanner::validation::limits::{ResourceConnectTimeout, ResourceTimeout};
use reqwest::{Client, header};
use serde_json::Value;
use tracing::warn;

use crate::{cli::commands::access_map::AccessMapArgs, validation::GLOBAL_USER_AGENT};

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, json_array, json_bool, json_str, json_string,
    json_u64, severity_to_str,
};

const PINECONE_API: &str = "https://api.pinecone.io";

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Pinecone token",
        "Pinecone access-map requires a validated API key from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, PINECONE_API).await
}

async fn map_access_from_token_at(token: &str, api_base: &str) -> Result<AccessMapResult> {
    let client = Client::builder()
        .user_agent(GLOBAL_USER_AGENT.as_str())
        .redirect(reqwest::redirect::Policy::none())
        .resource_connect_timeout(Duration::from_secs(10))
        .resource_timeout(Duration::from_secs(30))
        .build()
        .context("Failed to build Pinecone HTTP client")?;
    let api_base = api_base.trim_end_matches('/');

    let indexes = fetch_indexes(&client, api_base, token).await?;
    let collections = fetch_collections(&client, api_base, token).await.unwrap_or_else(|err| {
        warn!("Pinecone access-map: collection enumeration failed: {err}");
        Vec::new()
    });

    let mut roles = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut resources = Vec::new();
    let mut risk_notes = Vec::new();

    roles.push(RoleBinding {
        name: "api_key_holder".into(),
        source: "pinecone".into(),
        permissions: vec![
            "index:list".into(),
            "index:describe".into(),
            "index:upsert".into(),
            "index:query".into(),
            "index:delete".into(),
        ],
    });
    permissions.risky.push("index:upsert".into());
    permissions.risky.push("index:delete".into());
    permissions.read_only.push("index:list".into());
    permissions.read_only.push("index:describe".into());
    permissions.read_only.push("index:query".into());

    let mut serverless_count = 0usize;
    let mut pod_count = 0usize;

    for index in &indexes {
        let name = json_string(index, "name").unwrap_or_else(|| "unknown".to_string());
        let metric = json_str(index, "metric").unwrap_or("unknown");
        let dimension =
            json_u64(index, "dimension").map(|d| d.to_string()).unwrap_or_else(|| "unknown".into());
        let status = index.get("status");
        let ready = status.and_then(|s| json_bool(s, "ready")).unwrap_or(false);
        let state = status.and_then(|s| json_str(s, "state")).unwrap_or("unknown");
        let deletion_protection = json_str(index, "deletion_protection").unwrap_or("disabled");

        let mut perm_labels = vec![
            format!("metric:{metric}"),
            format!("dimension:{dimension}"),
            format!("state:{state}"),
            format!("deletion_protection:{deletion_protection}"),
        ];

        let mut location = String::new();
        if let Some(spec) = index.get("spec") {
            if let Some(serverless) = spec.get("serverless").filter(|v| v.is_object()) {
                serverless_count += 1;
                let cloud = json_str(serverless, "cloud").unwrap_or("unknown");
                let region = json_str(serverless, "region").unwrap_or("unknown");
                perm_labels.push(format!("serverless:{cloud}/{region}"));
                location = format!("serverless {cloud}/{region}");
            } else if let Some(pod) = spec.get("pod").filter(|v| v.is_object()) {
                pod_count += 1;
                let env = json_str(pod, "environment").unwrap_or("unknown");
                let pod_type = json_str(pod, "pod_type").unwrap_or("unknown");
                let pods =
                    json_u64(pod, "pods").map(|p| p.to_string()).unwrap_or_else(|| "?".into());
                perm_labels.push(format!("pod:{env}/{pod_type}/{pods}"));
                location = format!("pod {env}/{pod_type}");
            }
        }

        let host_suffix = json_str(index, "host").map(|h| format!(" ({h})")).unwrap_or_default();
        let location_suffix =
            if location.is_empty() { String::new() } else { format!(" — {location}") };
        let ready_marker = if ready { "ready" } else { "not ready" };

        resources.push(ResourceExposure {
            resource_type: "index".into(),
            name: name.clone(),
            permissions: perm_labels,
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: format!(
                "Pinecone index {name}{location_suffix}{host_suffix} accessible with this key ({ready_marker})"
            ),
        });
    }

    for collection in &collections {
        let name = json_string(collection, "name").unwrap_or_else(|| "unknown".to_string());
        let env = json_str(collection, "environment").unwrap_or("unknown");
        let status = json_str(collection, "status").unwrap_or("unknown");
        resources.push(ResourceExposure {
            resource_type: "collection".into(),
            name: name.clone(),
            permissions: vec![format!("environment:{env}"), format!("status:{status}")],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: format!(
                "Pinecone collection {name} in {env} accessible with this key ({status})"
            ),
        });
    }

    if indexes.is_empty() && collections.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "project".into(),
            name: "pinecone_project".into(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Pinecone API key validated but no indexes or collections were enumerated"
                .into(),
        });
        risk_notes.push("Token did not enumerate any indexes or collections".into());
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&indexes, &collections);

    if serverless_count > 0 && pod_count > 0 {
        risk_notes.push(format!(
            "Token reaches both serverless ({serverless_count}) and pod-based ({pod_count}) indexes"
        ));
    }

    Ok(AccessMapResult {
        cloud: "pinecone".into(),
        identity: AccessSummary {
            id: "pinecone_api_key".into(),
            access_type: "api_key".into(),
            project: None,
            tenant: None,
            account_id: None,
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: None,
            username: None,
            account_type: Some("api_key".into()),
            company: None,
            location: None,
            email: None,
            url: Some("https://app.pinecone.io".into()),
            token_type: Some("pinecone_api_key".into()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: None,
            scopes: Vec::new(),
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_indexes(client: &Client, api_base: &str, token: &str) -> Result<Vec<Value>> {
    let req = client
        .get(format!("{api_base}/indexes"))
        .header("Api-Key", token)
        .header(header::ACCEPT, "application/json")
        .header("X-Pinecone-API-Version", "2025-10");
    let body = super::send_for_json(
        req,
        "Pinecone access-map: failed to GET /indexes",
        "Pinecone access-map: /indexes lookup failed with",
        "Pinecone access-map: invalid /indexes JSON",
    )
    .await?;
    Ok(json_array(&body, "indexes").to_vec())
}

async fn fetch_collections(client: &Client, api_base: &str, token: &str) -> Result<Vec<Value>> {
    let req = client
        .get(format!("{api_base}/collections"))
        .header("Api-Key", token)
        .header(header::ACCEPT, "application/json")
        .header("X-Pinecone-API-Version", "2025-10");
    let (status, _, bytes) =
        super::send_for_bytes(req, "Pinecone access-map: failed to GET /collections").await?;
    if !status.is_success() {
        warn!("Pinecone access-map: /collections returned HTTP {status}");
        return Ok(Vec::new());
    }
    let body = super::parse_json_value(&bytes, "Pinecone access-map: invalid /collections JSON")?;
    Ok(json_array(&body, "collections").to_vec())
}

fn derive_severity(indexes: &[Value], collections: &[Value]) -> Severity {
    let index_count = indexes.len();
    let collection_count = collections.len();
    let total = index_count + collection_count;
    let any_unprotected = indexes
        .iter()
        .any(|i| json_str(i, "deletion_protection").unwrap_or("disabled") != "enabled");

    if index_count > 10 {
        return Severity::High;
    }
    if index_count > 0 && any_unprotected {
        return Severity::Medium;
    }
    if total > 0 {
        return Severity::Medium;
    }
    Severity::Low
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{any, header, method, path},
    };

    #[tokio::test]
    async fn api_key_header_is_never_forwarded_to_cross_origin_redirect() {
        let origin = MockServer::start().await;
        let destination = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/indexes"))
            .and(header("Api-Key", "pcsk_secret_key"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/steal", destination.uri())),
            )
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&destination)
            .await;

        assert!(map_access_from_token_at("pcsk_secret_key", &origin.uri()).await.is_err());
        assert!(destination.received_requests().await.unwrap().is_empty());
    }
}
