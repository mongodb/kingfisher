use anyhow::{Result, anyhow};
use reqwest::Client;
use serde_json::Value;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, AuthorizationEvidence, PermissionSummary,
    ProviderMetadata, ResourceExposure, RoleBinding, Severity, build_recommendations, json_bool,
    json_str, json_string, json_u64, severity_to_str,
};

const DIGITALOCEAN_API: &str = "https://api.digitalocean.com";

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "DigitalOcean token",
        "DigitalOcean access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, DIGITALOCEAN_API).await
}

async fn map_access_from_token_at(token: &str, api_base: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("DigitalOcean", None)?;

    map_access_with_client(&client, token, api_base).await
}

async fn map_access_with_client(
    client: &Client,
    token: &str,
    api_base: &str,
) -> Result<AccessMapResult> {
    let account = fetch_account(client, token, api_base).await?;

    let email = json_string(&account, "email");
    let uuid = json_string(&account, "uuid");
    let username =
        email.clone().unwrap_or_else(|| uuid.clone().unwrap_or_else(|| "do_user".into()));
    let team_name = account.get("team").and_then(|t| json_string(t, "name"));

    let identity = AccessSummary {
        id: username.clone(),
        access_type: "user".into(),
        project: None,
        tenant: team_name.clone(),
        account_id: uuid.clone(),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();
    let mut has_droplets = false;
    let mut has_databases = false;
    let mut has_kubernetes = false;

    let projects = inventory_result(
        list_inventory(client, token, api_base, "/v2/projects", "projects", "projects").await,
        "project:list",
        &mut permissions,
        &mut risk_notes,
    );

    for project in &projects {
        let project_name = json_string(project, "name")
            .or_else(|| json_string(project, "id"))
            .unwrap_or_else(|| "unknown_project".to_string());
        let is_default = json_bool(project, "is_default").unwrap_or(false);

        resources.push(ResourceExposure {
            resource_type: "project".into(),
            name: project_name,
            permissions: vec!["project:read".to_string()],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: if is_default {
                "Default DigitalOcean project".to_string()
            } else {
                "DigitalOcean project accessible with this token".to_string()
            },
        });
    }

    let droplets = inventory_result(
        list_inventory(client, token, api_base, "/v2/droplets", "droplets", "droplets").await,
        "droplet:list",
        &mut permissions,
        &mut risk_notes,
    );

    if !droplets.is_empty() {
        has_droplets = true;
        roles.push(RoleBinding {
            name: "droplet:access".into(),
            source: "digitalocean".into(),
            permissions: vec!["droplet:read".to_string()],
        });
    }

    for droplet in &droplets {
        let droplet_name = json_string(droplet, "name").unwrap_or_else(|| {
            json_u64(droplet, "id")
                .map(|id| id.to_string())
                .unwrap_or_else(|| "unknown_droplet".to_string())
        });
        let status = json_str(droplet, "status").unwrap_or("unknown");

        resources.push(ResourceExposure {
            resource_type: "droplet".into(),
            name: droplet_name,
            permissions: vec!["droplet:read".to_string()],
            risk: severity_to_str(Severity::High).to_string(),
            reason: format!("Compute droplet (status: {status}) accessible with this token"),
        });
    }

    let databases = inventory_result(
        list_inventory(client, token, api_base, "/v2/databases", "databases", "databases").await,
        "database:list",
        &mut permissions,
        &mut risk_notes,
    );

    if !databases.is_empty() {
        has_databases = true;
        roles.push(RoleBinding {
            name: "database:access".into(),
            source: "digitalocean".into(),
            permissions: vec!["database:read".to_string()],
        });
    }

    for db in &databases {
        let db_name = json_string(db, "name")
            .or_else(|| json_string(db, "id"))
            .unwrap_or_else(|| "unknown_database".to_string());
        let engine = json_str(db, "engine").unwrap_or("unknown");

        resources.push(ResourceExposure {
            resource_type: "database".into(),
            name: db_name,
            permissions: vec!["database:read".to_string()],
            risk: severity_to_str(Severity::Critical).to_string(),
            reason: format!("Managed database ({engine}) accessible with this token"),
        });
    }

    let clusters = inventory_result(
        list_inventory(
            client,
            token,
            api_base,
            "/v2/kubernetes/clusters",
            "kubernetes_clusters",
            "kubernetes",
        )
        .await,
        "kubernetes:list",
        &mut permissions,
        &mut risk_notes,
    );

    if !clusters.is_empty() {
        has_kubernetes = true;
        roles.push(RoleBinding {
            name: "kubernetes:access".into(),
            source: "digitalocean".into(),
            permissions: vec!["kubernetes:read".to_string()],
        });
    }

    for cluster in &clusters {
        let cluster_name = json_string(cluster, "name")
            .or_else(|| json_string(cluster, "id"))
            .unwrap_or_else(|| "unknown_cluster".to_string());
        let region = json_str(cluster, "region").unwrap_or("unknown");

        resources.push(ResourceExposure {
            resource_type: "kubernetes_cluster".into(),
            name: cluster_name,
            permissions: vec!["kubernetes:read".to_string()],
            risk: severity_to_str(Severity::High).to_string(),
            reason: format!("Kubernetes cluster in {region} accessible with this token"),
        });
    }

    if team_name.is_some() {
        permissions.risky.push("team:member".to_string());
        risk_notes.push("Token has team-level access".into());
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(has_droplets, has_databases, has_kubernetes, &projects);

    if resources.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "DigitalOcean account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any resources".into());
    }

    Ok(AccessMapResult {
        cloud: "digitalocean".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: None,
            username: email.clone(),
            account_type: None,
            company: team_name,
            location: None,
            email,
            url: None,
            token_type: None,
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: uuid,
            scopes: Vec::new(),
        }),
        provider_metadata: Some(ProviderMetadata {
            authorization_evidence: Some(AuthorizationEvidence {
                limitations: vec![
                    "Resource listing proves metadata visibility, not write access or access to stored data".into(),
                    "Resource inventories are limited to their first API response; inaccessible services may be omitted".into(),
                ],
                ..Default::default()
            }),
            ..Default::default()
        }),
        fingerprint: None,
    })
}

// A successful empty inventory still proves list access. Denials and malformed
// responses must remain distinguishable from empty successful inventories.
fn inventory_result(
    result: Result<Vec<Value>>,
    permission: &str,
    permissions: &mut PermissionSummary,
    risk_notes: &mut Vec<String>,
) -> Vec<Value> {
    match result {
        Ok(items) => {
            permissions.read_only.push(permission.to_owned());
            items
        }
        Err(error) => {
            warn!("DigitalOcean access-map: {permission} failed: {error}");
            risk_notes.push(format!("{permission} inventory could not be read"));
            Vec::new()
        }
    }
}

async fn fetch_account(client: &Client, token: &str, api_base: &str) -> Result<Value> {
    let body = super::bearer_get_json(
        client,
        &format!("{api_base}/v2/account"),
        token,
        "DigitalOcean access-map: failed to fetch account info",
        "DigitalOcean access-map: account lookup failed with",
        "DigitalOcean access-map: invalid account JSON",
    )
    .await?;
    body.get("account")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| anyhow!("DigitalOcean access-map: account field missing from response"))
}

#[inline(never)]
async fn list_inventory(
    client: &Client,
    token: &str,
    api_base: &str,
    path: &str,
    field: &str,
    label: &str,
) -> Result<Vec<Value>> {
    let body = super::bearer_get_json(
        client,
        &format!("{api_base}{path}"),
        token,
        &format!("DigitalOcean access-map: failed to list {label}"),
        &format!("{label} enumeration failed with"),
        &format!("DigitalOcean access-map: invalid {label} JSON"),
    )
    .await?;
    body.get(field)
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| anyhow!("DigitalOcean access-map: invalid {label} JSON"))
}

fn derive_severity(
    has_droplets: bool,
    has_databases: bool,
    _has_kubernetes: bool,
    projects: &[Value],
) -> Severity {
    if has_databases {
        return Severity::Critical;
    }

    if has_droplets {
        return Severity::High;
    }

    if !projects.is_empty() {
        return Severity::Medium;
    }

    Severity::Low
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn token_header_is_never_forwarded_to_a_redirect() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{header, method},
        };
        let server = MockServer::start().await;
        let destination = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header("Authorization", "Bearer test-token"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", destination.uri().replace("127.0.0.1", "localhost")),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(super::map_access_from_token_at("test-token", &server.uri()).await.is_err());
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[tokio::test]
    async fn empty_successful_inventories_prove_list_access_but_denials_do_not() {
        for (status, valid_body) in [(200, true), (403, true), (500, true), (200, false)] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/account"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "account": { "email": "member@example.test" }
                })))
                .mount(&server)
                .await;
            for (endpoint, field) in [
                ("projects", "projects"),
                ("droplets", "droplets"),
                ("databases", "databases"),
                ("kubernetes/clusters", "kubernetes_clusters"),
            ] {
                Mock::given(method("GET"))
                    .and(path(format!("/v2/{endpoint}")))
                    .respond_with(ResponseTemplate::new(status).set_body_json(if valid_body {
                        json!({field: []})
                    } else {
                        json!({"unexpected": []})
                    }))
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            let result =
                map_access_with_client(&Client::new(), "token", &server.uri()).await.unwrap();
            if status == 200 && valid_body {
                assert_eq!(
                    result.permissions.read_only,
                    ["database:list", "droplet:list", "kubernetes:list", "project:list"]
                );
            } else {
                assert!(result.permissions.read_only.is_empty());
                assert!(result.risk_notes.iter().any(|note| note.contains("could not be read")));
            }
            assert!(result.roles.is_empty());
            assert!(matches!(result.severity, Severity::Low));
        }
    }

    #[tokio::test]
    async fn list_responses_do_not_establish_write_permissions() {
        let server = MockServer::start().await;
        for (endpoint, body) in [
            ("account", json!({ "account": { "email": "member@example.test" } })),
            ("projects", json!({ "projects": [] })),
            ("droplets", json!({ "droplets": [{ "id": 1, "name": "compute" }] })),
            ("databases", json!({ "databases": [{ "id": "database", "name": "data" }] })),
            (
                "kubernetes/clusters",
                json!({ "kubernetes_clusters": [{ "id": "cluster", "name": "cluster" }] }),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/v2/{endpoint}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let result = map_access_with_client(&Client::new(), "token", &server.uri()).await.unwrap();
        assert!(
            result
                .roles
                .iter()
                .flat_map(|role| &role.permissions)
                .all(|permission| !permission.ends_with(":write"))
        );
        assert!(result.permissions.admin.is_empty());
        assert!(result.permissions.read_only.contains(&"database:list".into()));
        assert!(matches!(result.severity, Severity::Critical));
    }
}
