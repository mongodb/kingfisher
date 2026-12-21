use std::collections::HashSet;

use anyhow::{Result, anyhow};
use reqwest::{Client, Url};
use serde_json::Value;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, json_array, json_bool, json_str, json_string,
    severity_to_str,
};

const ASANA_API: &str = "https://app.asana.com/api/1.0";
const MAX_PAGES: usize = 50;

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Asana token",
        "Asana access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, ASANA_API, MAX_PAGES).await
}

async fn map_access_from_token_at(
    token: &str,
    api_base: &str,
    max_pages: usize,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("Asana", None)?;
    let api_base = api_base.trim_end_matches('/');

    let user = fetch_me(&client, api_base, token).await?;

    let user_name = json_string(&user, "name");
    let user_email = json_string(&user, "email");
    let user_gid = json_string(&user, "gid");
    let user_resource_type = json_string(&user, "resource_type");

    let username = user_name
        .clone()
        .or_else(|| user_email.clone())
        .unwrap_or_else(|| "asana_user".to_string());

    let workspaces = json_array(&user, "workspaces").to_vec();
    let primary_workspace = workspaces.first();

    let identity = AccessSummary {
        id: username.clone(),
        access_type: user_resource_type.clone().unwrap_or_else(|| "user".to_string()),
        project: primary_workspace.and_then(|ws| json_string(ws, "name")),
        tenant: primary_workspace.and_then(|ws| json_string(ws, "gid")),
        account_id: user_gid.clone(),
    };

    let mut roles = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut resources = Vec::new();
    let mut risk_notes = Vec::new();

    roles.push(RoleBinding {
        name: "workspace_member".into(),
        source: "asana".into(),
        permissions: vec!["workspace:member".into()],
    });
    permissions.risky.push("workspace:member".into());

    let list_ctx = AsanaListContext { client: &client, api_base, token, max_pages };

    for workspace in &workspaces {
        let ws_gid = json_string(workspace, "gid").unwrap_or_else(|| "unknown".into());
        let ws_name = json_string(workspace, "name").unwrap_or_else(|| ws_gid.clone());
        let is_org = json_bool(workspace, "is_organization").unwrap_or(false);
        let resource_label = if is_org { "organization" } else { "workspace" };

        resources.push(ResourceExposure {
            resource_type: resource_label.into(),
            name: ws_name.clone(),
            permissions: vec![format!("{resource_label}:member")],
            risk: severity_to_str(if is_org { Severity::Medium } else { Severity::Low })
                .to_string(),
            reason: if is_org {
                format!("Asana organization {ws_name} accessible with this token")
            } else {
                format!("Asana workspace {ws_name} accessible with this token")
            },
        });

        let (projects, project_note) = list_projects(&list_ctx, &ws_gid, &ws_name).await;
        if let Some(note) = project_note {
            risk_notes.push(note);
        }

        for project in &projects {
            let project_name = json_string(project, "name")
                .or_else(|| json_string(project, "gid"))
                .unwrap_or_else(|| "unknown_project".to_string());
            let privacy = json_str(project, "privacy_setting").unwrap_or("unknown");
            let archived = json_bool(project, "archived").unwrap_or(false);

            let risk = match privacy {
                "public_to_workspace" => Severity::Medium,
                "private_to_team" => Severity::Low,
                _ => Severity::Low,
            };

            let mut perm_labels = vec![format!("project:{privacy}")];
            if archived {
                perm_labels.push("archived".into());
            }

            resources.push(ResourceExposure {
                resource_type: "project".into(),
                name: format!("{ws_name}/{project_name}"),
                permissions: perm_labels,
                risk: severity_to_str(risk).to_string(),
                reason: format!(
                    "Asana project in workspace {ws_name} accessible with this token ({privacy})"
                ),
            });
        }

        if is_org {
            let (teams, team_note) = list_teams(&list_ctx, &ws_gid, &ws_name).await;
            if let Some(note) = team_note {
                risk_notes.push(note);
            }

            for team in &teams {
                let team_name = json_string(team, "name")
                    .or_else(|| json_string(team, "gid"))
                    .unwrap_or_else(|| "unknown_team".to_string());
                roles.push(RoleBinding {
                    name: format!("team:{team_name}"),
                    source: "asana".into(),
                    permissions: Vec::new(),
                });
            }
        }
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&workspaces, &resources);

    if workspaces.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Asana account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any workspaces".into());
    }

    let token_type = classify_token(token);

    Ok(AccessMapResult {
        cloud: "asana".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: user_name,
            username: user_email.clone(),
            account_type: user_resource_type,
            company: primary_workspace.and_then(|ws| json_string(ws, "name")),
            location: None,
            email: user_email,
            url: Some("https://app.asana.com".into()),
            token_type: Some(token_type.to_string()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: user_gid,
            scopes: Vec::new(),
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_me(client: &Client, api_base: &str, token: &str) -> Result<Value> {
    let url = format!(
        "{api_base}/users/me?opt_fields=gid,name,email,resource_type,workspaces.gid,workspaces.name,workspaces.is_organization,workspaces.resource_type"
    );

    let envelope = super::bearer_get_json(
        client,
        &url,
        token,
        "Asana access-map: failed to fetch /users/me",
        "Asana access-map: /users/me lookup failed with",
        "Asana access-map: invalid /users/me JSON",
    )
    .await?;
    envelope
        .get("data")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| anyhow!("Asana access-map: /users/me returned no data"))
}

struct AsanaListContext<'a> {
    client: &'a Client,
    api_base: &'a str,
    token: &'a str,
    max_pages: usize,
}

async fn list_paginated(
    ctx: &AsanaListContext<'_>,
    path: &str,
    query_params: &[(&str, &str)],
    kind: &str,
    ws_label: &str,
) -> (Vec<Value>, Option<String>) {
    let mut items = Vec::new();
    let mut offset: Option<String> = None;
    let mut seen_offsets = HashSet::new();
    let max_pages = ctx.max_pages.max(1);

    for page in 1..=max_pages {
        let mut url = match Url::parse(&format!("{}{path}", ctx.api_base)) {
            Ok(url) => url,
            Err(err) => {
                let note = format!(
                    "Asana {kind} enumeration failed for workspace {ws_label}: invalid URL: {err}"
                );
                warn!("{note}");
                return (items, Some(note));
            }
        };
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query_params {
                pairs.append_pair(k, v);
            }
            if let Some(ref next_offset) = offset {
                pairs.append_pair("offset", next_offset);
            }
        }

        let envelope = match super::bearer_get_json(
            ctx.client,
            url.as_str(),
            ctx.token,
            &format!("Asana access-map: failed to list {kind}s"),
            &format!("Asana access-map: {kind} enumeration failed with"),
            &format!("Asana access-map: invalid {kind}s JSON"),
        )
        .await
        {
            Ok(envelope) => envelope,
            Err(err) => {
                let note = if page == 1 {
                    format!("Asana {kind} enumeration failed for workspace {ws_label}: {err}")
                } else {
                    format!(
                        "Asana {kind} enumeration for workspace {ws_label} stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (items, Some(note));
            }
        };

        let Some(data) = envelope.get("data").and_then(Value::as_array) else {
            let note = if page == 1 {
                format!(
                    "Asana {kind} enumeration failed for workspace {ws_label}: response missing data array"
                )
            } else {
                format!(
                    "Asana {kind} enumeration for workspace {ws_label} stopped on page {page}: response missing data array; results are partial"
                )
            };
            warn!("{note}");
            return (items, Some(note));
        };
        items.extend(data.iter().cloned());

        let next_offset = envelope
            .get("next_page")
            .and_then(|np| json_string(np, "offset"))
            .filter(|value| !value.is_empty());

        match next_offset {
            None => return (items, None),
            Some(next) => {
                if !seen_offsets.insert(next.clone()) {
                    let note = format!(
                        "Asana {kind} enumeration for workspace {ws_label} stopped after detecting a repeated pagination offset; results may be partial"
                    );
                    warn!("{note}");
                    return (items, Some(note));
                }
                if page == max_pages {
                    let note = format!(
                        "Asana {kind} enumeration for workspace {ws_label} stopped after {max_pages} pages; results may be partial"
                    );
                    warn!("{note}");
                    return (items, Some(note));
                }
                offset = Some(next);
            }
        }
    }

    (items, None)
}

async fn list_projects(
    ctx: &AsanaListContext<'_>,
    workspace_gid: &str,
    workspace_label: &str,
) -> (Vec<Value>, Option<String>) {
    list_paginated(
        ctx,
        "/projects",
        &[
            ("workspace", workspace_gid),
            ("limit", "50"),
            ("opt_fields", "gid,name,privacy_setting,archived"),
        ],
        "project",
        workspace_label,
    )
    .await
}

async fn list_teams(
    ctx: &AsanaListContext<'_>,
    workspace_gid: &str,
    workspace_label: &str,
) -> (Vec<Value>, Option<String>) {
    list_paginated(
        ctx,
        "/users/me/teams",
        &[("organization", workspace_gid), ("limit", "50"), ("opt_fields", "gid,name")],
        "team",
        workspace_label,
    )
    .await
}

fn classify_token(token: &str) -> &'static str {
    if token.starts_with("2/") {
        "personal_access_token_v2"
    } else if token.starts_with("1/") {
        "personal_access_token_v1"
    } else if token.starts_with("0/") {
        "oauth_or_legacy_pat"
    } else {
        "asana_token"
    }
}

fn derive_severity(workspaces: &[Value], resources: &[ResourceExposure]) -> Severity {
    let has_org = workspaces.iter().any(|ws| json_bool(ws, "is_organization").unwrap_or(false));
    let project_count = resources.iter().filter(|r| r.resource_type == "project").count();

    if has_org && project_count > 20 {
        return Severity::High;
    }
    if has_org || project_count > 5 {
        return Severity::Medium;
    }
    if !workspaces.is_empty() {
        return Severity::Low;
    }
    Severity::Low
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param, query_param_is_missing},
    };

    async fn mount_me(server: &MockServer, is_org: bool) {
        Mock::given(method("GET"))
            .and(path("/users/me"))
            .and(header("authorization", "Bearer 2/test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "gid": "u1",
                    "name": "Alice",
                    "email": "alice@example.test",
                    "resource_type": "user",
                    "workspaces": [{
                        "gid": "ws1",
                        "name": "Acme",
                        "is_organization": is_org,
                        "resource_type": "workspace"
                    }]
                }
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn paginates_projects_and_teams_across_multiple_pages() {
        let server = MockServer::start().await;
        mount_me(&server, true).await;

        let page1_projects: Vec<Value> = (1..=15)
            .map(|i| json!({"gid": format!("p{i}"), "name": format!("Proj {i}"), "privacy_setting": "public_to_workspace", "archived": false}))
            .collect();
        let page2_projects: Vec<Value> = (16..=22)
            .map(|i| json!({"gid": format!("p{i}"), "name": format!("Proj {i}"), "privacy_setting": "private_to_team", "archived": false}))
            .collect();

        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param("workspace", "ws1"))
            .and(query_param("limit", "50"))
            .and(query_param_is_missing("offset"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": page1_projects,
                "next_page": {"offset": "cursor-page-2"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param("workspace", "ws1"))
            .and(query_param("offset", "cursor-page-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": page2_projects,
                "next_page": null
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/users/me/teams"))
            .and(query_param("organization", "ws1"))
            .and(query_param_is_missing("offset"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "t1", "name": "Engineering"}],
                "next_page": {"offset": "teams-page-2"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/users/me/teams"))
            .and(query_param("organization", "ws1"))
            .and(query_param("offset", "teams-page-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "t2", "name": "Security"}],
                "next_page": null
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = map_access_from_token_at("2/test-token", &server.uri(), 10).await.unwrap();
        let project_names: Vec<&str> = result
            .resources
            .iter()
            .filter(|r| r.resource_type == "project")
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(project_names.len(), 22);
        assert!(project_names.contains(&"Acme/Proj 1"));
        assert!(project_names.contains(&"Acme/Proj 22"));
        // Crossing >20 projects in an org elevates severity to High.
        assert!(matches!(result.severity, Severity::High));
        let role_names: Vec<&str> = result.roles.iter().map(|r| r.name.as_str()).collect();
        assert!(role_names.contains(&"team:Engineering"));
        assert!(role_names.contains(&"team:Security"));
        assert!(result.risk_notes.is_empty(), "unexpected risk_notes: {:?}", result.risk_notes);
    }

    #[tokio::test]
    async fn records_page_cap_and_mid_pagination_and_initial_failures_in_risk_notes() {
        // Case 1: Page cap stops pagination, keeps collected pages, and sets partial coverage.
        let server = MockServer::start().await;
        mount_me(&server, false).await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param_is_missing("offset"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "p1", "name": "Page One", "privacy_setting": "public_to_workspace"}],
                "next_page": {"offset": "c2"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param("offset", "c2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "p2", "name": "Page Two", "privacy_setting": "public_to_workspace"}],
                "next_page": {"offset": "c3"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let capped = map_access_from_token_at("2/test-token", &server.uri(), 2).await.unwrap();
        let project_count =
            capped.resources.iter().filter(|r| r.resource_type == "project").count();
        assert_eq!(project_count, 2);
        assert!(capped.risk_notes.iter().any(|n| n.contains("stopped after 2 pages")));
        assert_eq!(super::super::assessment::assess_for_test(&capped).coverage, "partial");

        // Case 2: Page 2 failure preserves page 1 projects and records a partial note.
        let server = MockServer::start().await;
        mount_me(&server, false).await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param_is_missing("offset"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "p1", "name": "Kept Project", "privacy_setting": "public_to_workspace"}],
                "next_page": {"offset": "c2"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param("offset", "c2"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;

        let partial = map_access_from_token_at("2/test-token", &server.uri(), 5).await.unwrap();
        assert!(partial.resources.iter().any(|r| r.name == "Acme/Kept Project"));
        assert!(partial.risk_notes.iter().any(|n| n.contains("stopped on page 2")));

        // Case 3: Page 1 project + team failures are both recorded in risk_notes.
        let server = MockServer::start().await;
        mount_me(&server, true).await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/users/me/teams"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let failed = map_access_from_token_at("2/test-token", &server.uri(), 5).await.unwrap();
        assert!(failed.risk_notes.iter().any(|n| n.contains("project enumeration failed")));
        assert!(failed.risk_notes.iter().any(|n| n.contains("team enumeration failed")));
        assert_eq!(super::super::assessment::assess_for_test(&failed).coverage, "partial");

        // Case 4: Repeated offset breaks pagination loop cleanly.
        let server = MockServer::start().await;
        mount_me(&server, false).await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param_is_missing("offset"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "p1", "name": "One"}],
                "next_page": {"offset": "loop-cursor"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .and(query_param("offset", "loop-cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"gid": "p2", "name": "Two"}],
                "next_page": {"offset": "loop-cursor"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let looped = map_access_from_token_at("2/test-token", &server.uri(), 10).await.unwrap();
        assert!(looped.risk_notes.iter().any(|n| n.contains("repeated pagination offset")));
    }
}
