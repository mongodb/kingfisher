use anyhow::{Result, anyhow};
use reqwest::{Client, header};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

// ---------------------------------------------------------------------------
// API response types
// ---------------------------------------------------------------------------

struct AlgoliaKeyInfo {
    acl: Vec<String>,
    indexes: Vec<String>,
    validity: i64,
    description: String,
}

// ---------------------------------------------------------------------------
// ACL classification
// ---------------------------------------------------------------------------

fn classify_acl(acl: &str) -> AclCategory {
    match acl {
        "admin" | "editSettings" | "listIndexes" | "deleteIndex" => AclCategory::Admin,
        "addObject" | "deleteObject" | "browse" => AclCategory::Risky,
        "search" | "analytics" | "recommendation" | "usage" => AclCategory::Read,
        _ => AclCategory::Read,
    }
}

enum AclCategory {
    Admin,
    Risky,
    Read,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "Algolia credential file",
        "Algolia access-map requires a credential file with app_id and api_key",
    )?;
    let json = super::parse_json_value(
        raw.as_bytes(),
        "Algolia credential file must be valid JSON with app_id and api_key",
    )?;

    let app_id = json
        .get("app_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("Algolia credential JSON missing 'app_id'"))?;
    let api_key = json
        .get("api_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("Algolia credential JSON missing 'api_key'"))?;

    map_access_from_credentials(app_id, api_key).await
}

fn validate_algolia_app_id(raw: &str) -> Result<String> {
    let app_id = raw.trim();
    // Algolia app_id is interpolated as `{app_id}-dsn` in the DNS hostname, so it
    // must be a single DNS-safe label fragment with no dots, slashes, or authority delimiters.
    if app_id.is_empty()
        || app_id.len() > 59
        || app_id.starts_with('-')
        || app_id.ends_with('-')
        || !app_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(anyhow!(
            "Invalid Algolia app_id: must contain only ASCII alphanumerics or hyphens (1-59 chars)"
        ));
    }
    Ok(app_id.to_string())
}

pub async fn map_access_from_credentials(app_id: &str, api_key: &str) -> Result<AccessMapResult> {
    let app_id = validate_algolia_app_id(app_id)?;
    let base = format!("https://{app_id}-dsn.algolia.net");
    map_access_from_credentials_at(&app_id, api_key, &base).await
}

async fn map_access_from_credentials_at(
    app_id: &str,
    api_key: &str,
    base: &str,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("Algolia", None)?;
    let base = base.trim_end_matches('/');
    let mut risk_notes: Vec<String> = Vec::new();
    let mut permissions = PermissionSummary::default();

    // Fetch key info
    let key_info = fetch_key_info(&client, base, app_id, api_key).await?;

    // Classify ACLs
    for acl in &key_info.acl {
        match classify_acl(acl) {
            AclCategory::Admin => permissions.admin.push(format!("acl:{acl}")),
            AclCategory::Risky => permissions.risky.push(format!("acl:{acl}")),
            AclCategory::Read => permissions.read_only.push(format!("acl:{acl}")),
        }
    }

    // Fetch indexes
    let indexes = fetch_indexes(&client, base, app_id, api_key).await.unwrap_or_else(|err| {
        warn!("Algolia access-map: index listing failed: {err}");
        risk_notes.push(format!("Index listing failed: {err}"));
        Vec::new()
    });

    // Determine severity
    let has_admin = !permissions.admin.is_empty();
    let has_risky = !permissions.risky.is_empty();
    let severity = if has_admin {
        Severity::Critical
    } else if has_risky {
        Severity::High
    } else {
        Severity::Medium
    };

    let wildcard_indexes = key_info.indexes.contains(&"*".to_string());
    if wildcard_indexes {
        risk_notes.push("API key has wildcard index access (all indexes)".to_string());
    }
    if key_info.validity == 0 {
        risk_notes.push("API key has no validity limit (does not expire)".to_string());
    }

    let roles = vec![RoleBinding {
        name: "algolia_api_key".into(),
        source: "algolia".into(),
        permissions: key_info.acl.iter().map(|a| format!("acl:{a}")).collect(),
    }];

    let mut resources = vec![ResourceExposure {
        resource_type: "algolia_application".into(),
        name: app_id.to_string(),
        permissions: key_info.acl.iter().map(|a| format!("acl:{a}")).collect(),
        risk: severity_to_str(severity).to_string(),
        reason: "Algolia application reachable with this API key".to_string(),
    }];

    for idx in &indexes {
        resources.push(ResourceExposure {
            resource_type: "algolia_index".into(),
            name: idx.clone(),
            permissions: vec!["index:accessible".into()],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: "Index accessible via this API key".to_string(),
        });
    }

    permissions.sort_and_dedup();

    Ok(AccessMapResult {
        cloud: "algolia".into(),
        identity: AccessSummary {
            id: format!("{app_id}:{}", &api_key[..api_key.len().min(8)]),
            access_type: "api_key".into(),
            project: Some(app_id.to_string()),
            tenant: None,
            account_id: Some(app_id.to_string()),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: if key_info.description.is_empty() { None } else { Some(key_info.description) },
            token_type: Some("api_key".into()),
            scopes: key_info.acl,
            ..Default::default()
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------

async fn fetch_key_info(
    client: &Client,
    base: &str,
    app_id: &str,
    api_key: &str,
) -> Result<AlgoliaKeyInfo> {
    let v = super::send_for_json(
        client
            .get(format!("{base}/1/keys/{api_key}"))
            .header("X-Algolia-Application-Id", app_id)
            .header("X-Algolia-API-Key", api_key)
            .header(header::ACCEPT, "application/json"),
        "Algolia access-map: failed to query key info",
        "Algolia access-map: key info endpoint returned",
        "Algolia access-map: invalid key info JSON",
    )
    .await?;
    Ok(AlgoliaKeyInfo {
        acl: super::json_string_vec(&v, "acl"),
        indexes: super::json_string_vec(&v, "indexes"),
        validity: super::json_i64(&v, "validity").unwrap_or(0),
        description: super::json_string(&v, "description").unwrap_or_default(),
    })
}

async fn fetch_indexes(
    client: &Client,
    base: &str,
    app_id: &str,
    api_key: &str,
) -> Result<Vec<String>> {
    let v = super::send_for_json(
        client
            .get(format!("{base}/1/indexes"))
            .header("X-Algolia-Application-Id", app_id)
            .header("X-Algolia-API-Key", api_key)
            .header(header::ACCEPT, "application/json"),
        "Algolia access-map: failed to list indexes",
        "Algolia access-map: index listing returned",
        "Algolia access-map: invalid index list JSON",
    )
    .await?;
    Ok(super::json_array(&v, "items")
        .iter()
        .filter_map(|i| super::json_string(i, "name"))
        .filter(|n| !n.is_empty())
        .collect())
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
            .and(path("/1/keys/secret-algolia-key"))
            .and(header("X-Algolia-API-Key", "secret-algolia-key"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/1/keys/steal", destination.uri())),
            )
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&destination)
            .await;

        assert!(
            map_access_from_credentials_at("app123", "secret-algolia-key", &origin.uri())
                .await
                .is_err()
        );
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn validate_algolia_app_id_rejects_url_authority_injection() {
        assert_eq!(validate_algolia_app_id("ABC123-test").unwrap(), "ABC123-test");
        for bad in ["", "evil.com#", "a@b", "a/b", "-bad", "bad-", "a.b", &"a".repeat(60)] {
            assert!(validate_algolia_app_id(bad).is_err(), "should reject {bad:?}");
        }
    }
}
