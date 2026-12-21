use anyhow::{Result, anyhow};
use reqwest::{Client, header};
use serde_json::{Value, json};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    ResourceExposure, RoleBinding, Severity, build_recommendations, json_array, json_bool,
    json_str, json_string, severity_to_str,
};

const MONDAY_API: &str = "https://api.monday.com/v2";

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "monday.com token",
        "monday.com access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("monday.com", None)?;

    let me = fetch_me(&client, token).await?;

    let me_name = json_string(&me, "name");
    let me_email = json_string(&me, "email");
    let is_admin = json_bool(&me, "is_admin").unwrap_or(false);
    let is_guest = json_bool(&me, "is_guest").unwrap_or(false);
    let is_view_only = json_bool(&me, "is_view_only").unwrap_or(false);

    let username =
        me_name.clone().or_else(|| me_email.clone()).unwrap_or_else(|| "monday_user".to_string());

    let user_id = me.get("id").filter(|v| !v.is_null()).map(value_to_string);
    let account = me.get("account");
    let account_slug = account.and_then(|a| json_string(a, "slug"));
    let account_id =
        account.and_then(|a| a.get("id")).filter(|v| !v.is_null()).map(value_to_string);
    let account_name = account.and_then(|a| json_string(a, "name"));
    let plan_tier = account.and_then(|a| a.get("plan")).and_then(|p| json_string(p, "tier"));

    let access_type = if is_guest {
        "guest"
    } else if is_view_only {
        "viewer"
    } else if is_admin {
        "admin"
    } else {
        "user"
    };

    let identity = AccessSummary {
        id: username.clone(),
        access_type: access_type.to_string(),
        project: account_name.clone().or_else(|| account_slug.clone()),
        tenant: account_slug.clone(),
        account_id: account_id.clone(),
    };

    let mut roles = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut resources = Vec::new();
    let mut risk_notes = Vec::new();

    if is_admin {
        roles.push(RoleBinding {
            name: "account_admin".into(),
            source: "monday".into(),
            permissions: vec!["account:admin".into()],
        });
        permissions.admin.push("account:admin".into());
        risk_notes.push("Token is attached to a monday.com account administrator".into());
    } else if is_guest {
        roles.push(RoleBinding {
            name: "guest".into(),
            source: "monday".into(),
            permissions: vec!["account:guest".into()],
        });
        permissions.read_only.push("account:guest".into());
    } else if is_view_only {
        roles.push(RoleBinding {
            name: "viewer".into(),
            source: "monday".into(),
            permissions: vec!["account:viewer".into()],
        });
        permissions.read_only.push("account:viewer".into());
    } else {
        roles.push(RoleBinding {
            name: "member".into(),
            source: "monday".into(),
            permissions: vec!["account:member".into()],
        });
        permissions.risky.push("account:member".into());
    }

    for team in json_array(&me, "teams") {
        let team_name = json_string(team, "name").unwrap_or_else(|| "unknown_team".into());
        roles.push(RoleBinding {
            name: format!("team:{team_name}"),
            source: "monday".into(),
            permissions: Vec::new(),
        });
    }

    let workspaces = list_workspaces(&client, token).await.unwrap_or_else(|err| {
        warn!("monday.com access-map: workspace enumeration failed: {err}");
        Vec::new()
    });

    for workspace in &workspaces {
        let ws_name = json_string(workspace, "name")
            .or_else(|| workspace.get("id").filter(|v| !v.is_null()).map(value_to_string))
            .unwrap_or_else(|| "unknown_workspace".to_string());
        let kind = json_str(workspace, "kind").unwrap_or("unknown");
        let state = json_str(workspace, "state").unwrap_or("active");

        let risk = match kind {
            "open" => Severity::Medium,
            "closed" => Severity::Low,
            _ => Severity::Low,
        };

        resources.push(ResourceExposure {
            resource_type: "workspace".into(),
            name: ws_name,
            permissions: vec![format!("workspace:{kind}"), format!("state:{state}")],
            risk: severity_to_str(risk).to_string(),
            reason: format!("monday.com {kind} workspace accessible with this token"),
        });
    }

    let boards = list_boards(&client, token).await.unwrap_or_else(|err| {
        warn!("monday.com access-map: board enumeration failed: {err}");
        Vec::new()
    });

    for board in &boards {
        let board_name = json_string(board, "name")
            .or_else(|| board.get("id").filter(|v| !v.is_null()).map(value_to_string))
            .unwrap_or_else(|| "unknown_board".to_string());
        let kind = json_str(board, "board_kind").unwrap_or("unknown");
        let state = json_str(board, "state").unwrap_or("active");

        let risk = match kind {
            "private" | "share" => Severity::Medium,
            _ => Severity::Low,
        };

        resources.push(ResourceExposure {
            resource_type: "board".into(),
            name: board_name,
            permissions: vec![format!("board:{kind}"), format!("state:{state}")],
            risk: severity_to_str(risk).to_string(),
            reason: format!("monday.com {kind} board accessible with this token"),
        });
    }

    permissions.sort_and_dedup();

    let severity =
        derive_severity(is_admin, is_guest, is_view_only, workspaces.len(), boards.len());

    if workspaces.is_empty() && boards.is_empty() {
        if !is_admin {
            resources.push(ResourceExposure {
                resource_type: "account".into(),
                name: account_name.clone().unwrap_or_else(|| username.clone()),
                permissions: Vec::new(),
                risk: severity_to_str(Severity::Low).to_string(),
                reason: "monday.com account associated with the token".into(),
            });
        }
        risk_notes.push(
            "Token did not enumerate any workspaces or boards (limited scope or empty account)"
                .into(),
        );
    }

    let token_type = if is_admin {
        Some("admin_api_token".into())
    } else if is_guest {
        Some("guest_api_token".into())
    } else {
        Some("api_token".into())
    };

    Ok(AccessMapResult {
        cloud: "monday".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: me_name,
            username: me_email.clone(),
            account_type: Some(access_type.to_string()),
            company: account_name,
            location: None,
            email: me_email,
            url: account_slug.map(|slug| format!("https://{slug}.monday.com")),
            token_type,
            created_at: json_string(&me, "created_at"),
            last_used_at: None,
            expires_at: None,
            user_id,
            scopes: Vec::new(),
        }),
        provider_metadata: Some(ProviderMetadata {
            version: plan_tier,
            ..ProviderMetadata::default()
        }),
        fingerprint: None,
    })
}

fn graphql_error_message(body: &Value) -> Option<String> {
    let errors = json_array(body, "errors");
    if errors.is_empty() {
        return None;
    }
    Some(errors.iter().filter_map(|e| json_str(e, "message")).collect::<Vec<_>>().join("; "))
}

async fn fetch_me(client: &Client, token: &str) -> Result<Value> {
    let query = r#"
        query {
            me {
                id
                name
                email
                is_admin
                is_guest
                is_view_only
                enabled
                created_at
                account { id name slug plan { tier } }
                teams { id name }
            }
        }
    "#;

    let body = send_query(client, token, query).await?;
    if let Some(message) = graphql_error_message(&body) {
        return Err(anyhow!("monday.com access-map: me query failed: {message}"));
    }

    body.get("data")
        .and_then(|d| d.get("me"))
        .filter(|v| !v.is_null())
        .cloned()
        .ok_or_else(|| anyhow!("monday.com access-map: me query returned no data"))
}

async fn list_workspaces(client: &Client, token: &str) -> Result<Vec<Value>> {
    let query = r#"
        query {
            workspaces(limit: 100) {
                id
                name
                kind
                state
            }
        }
    "#;

    let body = send_query(client, token, query).await?;
    if let Some(message) = graphql_error_message(&body) {
        warn!("monday.com access-map: workspaces query reported errors: {message}");
        return Ok(Vec::new());
    }

    Ok(body.get("data").map(|d| json_array(d, "workspaces").to_vec()).unwrap_or_default())
}

async fn list_boards(client: &Client, token: &str) -> Result<Vec<Value>> {
    let query = r#"
        query {
            boards(limit: 50) {
                id
                name
                board_kind
                state
            }
        }
    "#;

    let body = send_query(client, token, query).await?;
    if let Some(message) = graphql_error_message(&body) {
        warn!("monday.com access-map: boards query reported errors: {message}");
        return Ok(Vec::new());
    }

    Ok(body.get("data").map(|d| json_array(d, "boards").to_vec()).unwrap_or_default())
}

#[inline(never)]
async fn send_query(client: &Client, token: &str, query: &str) -> Result<Value> {
    let req = client
        .post(MONDAY_API)
        .header(header::AUTHORIZATION, token)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .json(&json!({ "query": query }));
    super::send_for_json(
        req,
        "monday.com access-map: request failed",
        "monday.com access-map: GraphQL request failed with",
        "monday.com access-map: invalid GraphQL response JSON",
    )
    .await
}

fn derive_severity(
    is_admin: bool,
    is_guest: bool,
    is_view_only: bool,
    workspace_count: usize,
    board_count: usize,
) -> Severity {
    if is_admin {
        return Severity::Critical;
    }

    if is_guest || is_view_only {
        return Severity::Low;
    }

    if workspace_count > 5 || board_count > 20 {
        return Severity::High;
    }

    if workspace_count > 0 || board_count > 0 {
        return Severity::Medium;
    }

    Severity::Low
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}
