use std::collections::HashSet;

use anyhow::{Result, anyhow};
use reqwest::{Client, Url};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const BITBUCKET_API: &str = "https://api.bitbucket.org/2.0";
const MAX_PAGES: usize = 50;

struct BitbucketUser {
    display_name: Option<String>,
    username: Option<String>,
    nickname: Option<String>,
    account_id: Option<String>,
    uuid: Option<String>,
    account_type: Option<String>,
}

struct BitbucketRepo {
    full_name: Option<String>,
    is_private: bool,
    slug: Option<String>,
}

struct BitbucketWorkspace {
    slug: Option<String>,
    name: Option<String>,
}

struct BitbucketWorkspacePermission {
    permission: Option<String>,
    workspace: Option<BitbucketWorkspace>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Bitbucket token",
        "Bitbucket access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, BITBUCKET_API, MAX_PAGES).await
}

async fn map_access_from_token_at(
    token: &str,
    api_base: &str,
    max_pages: usize,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("Bitbucket", None)?;
    let api_base = api_base.trim_end_matches('/');
    let base_origin = Url::parse(api_base)
        .map_err(|err| anyhow!("Bitbucket access-map: invalid API base URL: {err}"))?;

    let user_val = super::bearer_get_json(
        &client,
        &format!("{api_base}/user"),
        token,
        "Bitbucket access-map: failed to fetch user info",
        "Bitbucket access-map: user lookup failed with",
        "Bitbucket access-map: invalid user JSON",
    )
    .await?;
    let user = BitbucketUser {
        display_name: super::json_string(&user_val, "display_name"),
        username: super::json_string(&user_val, "username"),
        nickname: super::json_string(&user_val, "nickname"),
        account_id: super::json_string(&user_val, "account_id"),
        uuid: super::json_string(&user_val, "uuid"),
        account_type: super::json_string(&user_val, "type"),
    };

    let username = user
        .username
        .clone()
        .or_else(|| user.nickname.clone())
        .unwrap_or_else(|| "bitbucket_user".to_string());

    let identity = AccessSummary {
        id: username.clone(),
        access_type: user.account_type.clone().unwrap_or_else(|| "user".into()).to_lowercase(),
        project: None,
        tenant: None,
        account_id: user.account_id.clone().or_else(|| user.uuid.clone()),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();

    // Enumerate workspace memberships and permissions.
    let (workspace_perms, workspace_note) =
        list_workspace_permissions(&client, api_base, &base_origin, token, max_pages).await;
    if let Some(note) = workspace_note {
        risk_notes.push(note);
    }

    for wp in &workspace_perms {
        let ws_name = wp
            .workspace
            .as_ref()
            .and_then(|w| w.slug.clone().or_else(|| w.name.clone()))
            .unwrap_or_else(|| "unknown_workspace".to_string());
        let permission = wp.permission.clone().unwrap_or_else(|| "member".to_string());

        let risk = match permission.as_str() {
            "owner" => Severity::High,
            "collaborator" => Severity::Medium,
            _ => Severity::Low,
        };

        roles.push(RoleBinding {
            name: format!("workspace:{ws_name}"),
            source: "bitbucket".into(),
            permissions: vec![format!("workspace:{permission}")],
        });

        resources.push(ResourceExposure {
            resource_type: "workspace".into(),
            name: ws_name,
            permissions: vec![format!("workspace:{permission}")],
            risk: severity_to_str(risk).to_string(),
            reason: format!("Workspace membership with {permission} permission"),
        });

        match permission.as_str() {
            "owner" => permissions.admin.push(format!("workspace:{permission}")),
            "collaborator" => permissions.risky.push(format!("workspace:{permission}")),
            _ => permissions.read_only.push(format!("workspace:{permission}")),
        }
    }

    // Enumerate accessible repositories.
    let (repos, repo_note) =
        list_accessible_repos(&client, api_base, &base_origin, token, max_pages).await;
    if let Some(note) = repo_note {
        risk_notes.push(note);
    }

    for repo in &repos {
        let repo_name = repo
            .full_name
            .clone()
            .or_else(|| repo.slug.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let (risk, perm_label) = if repo.is_private {
            (Severity::Medium, "repo:private")
        } else {
            (Severity::Low, "repo:public")
        };

        resources.push(ResourceExposure {
            resource_type: "repository".into(),
            name: repo_name,
            permissions: vec![perm_label.to_string()],
            risk: severity_to_str(risk).to_string(),
            reason: if repo.is_private {
                "Accessible private repository".to_string()
            } else {
                "Accessible public repository".to_string()
            },
        });

        if repo.is_private {
            permissions.risky.push(perm_label.to_string());
        } else {
            permissions.read_only.push(perm_label.to_string());
        }
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&workspace_perms, &repos);

    if repos.is_empty() && workspace_perms.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Bitbucket account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any repositories or workspaces".into());
    }

    Ok(AccessMapResult {
        cloud: "bitbucket".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: user.display_name.clone(),
            username: user.username.clone().or_else(|| user.nickname.clone()),
            account_type: user.account_type.clone(),
            company: None,
            location: None,
            email: None,
            url: user.username.as_ref().map(|u| format!("https://bitbucket.org/{u}/")),
            token_type: None,
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: user.account_id.or(user.uuid),
            scopes: Vec::new(),
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

fn validate_next_page_url(base_origin: &Url, next_url: &str) -> Result<Url> {
    let parsed =
        base_origin.join(next_url).map_err(|err| anyhow!("invalid pagination URL: {err}"))?;
    let same_origin = parsed.scheme() == base_origin.scheme()
        && parsed.host_str() == base_origin.host_str()
        && parsed.port_or_known_default() == base_origin.port_or_known_default()
        && parsed.username().is_empty()
        && parsed.password().is_none();
    if !same_origin {
        return Err(anyhow!("pagination URL points to a different origin"));
    }
    Ok(parsed)
}

async fn list_paginated<T, F>(
    client: &Client,
    first_url: String,
    base_origin: &Url,
    token: &str,
    kind: &str,
    max_pages: usize,
    mut parse_item: F,
) -> (Vec<T>, Option<String>)
where
    F: FnMut(&serde_json::Value) -> T,
{
    let mut items = Vec::new();
    let max_pages = max_pages.max(1);
    let mut seen_urls = HashSet::new();
    seen_urls.insert(first_url.clone());
    let mut current_url = first_url;

    for page in 1..=max_pages {
        let page_json = match super::bearer_get_json(
            client,
            &current_url,
            token,
            &format!("Bitbucket access-map: failed to list {kind}"),
            &format!("Bitbucket access-map: {kind} enumeration failed with"),
            &format!("Bitbucket access-map: invalid {kind} JSON"),
        )
        .await
        {
            Ok(page_json) => page_json,
            Err(err) => {
                let note = if page == 1 {
                    format!("Bitbucket {kind} enumeration failed: {err}")
                } else {
                    format!(
                        "Bitbucket {kind} enumeration stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (items, Some(note));
            }
        };

        let Some(values) = page_json.get("values").and_then(serde_json::Value::as_array) else {
            let note = if page == 1 {
                format!("Bitbucket {kind} enumeration failed: response missing values array")
            } else {
                format!(
                    "Bitbucket {kind} enumeration stopped on page {page}: response missing values array; results are partial"
                )
            };
            warn!("{note}");
            return (items, Some(note));
        };

        for item in values {
            items.push(parse_item(item));
        }

        let next = super::json_string(&page_json, "next").filter(|value| !value.is_empty());
        match next {
            None => return (items, None),
            Some(next_raw) => {
                let next_url = match validate_next_page_url(base_origin, &next_raw) {
                    Ok(url) => url,
                    Err(err) => {
                        let note = format!(
                            "Bitbucket {kind} pagination rejected next URL: {err}; results are partial"
                        );
                        warn!("{note}");
                        return (items, Some(note));
                    }
                };
                let next_str = next_url.to_string();
                if !seen_urls.insert(next_str.clone()) {
                    let note = format!(
                        "Bitbucket {kind} pagination stopped after detecting a repeated next URL; results may be partial"
                    );
                    warn!("{note}");
                    return (items, Some(note));
                }
                if page == max_pages {
                    let note = format!(
                        "Bitbucket {kind} enumeration stopped after {max_pages} pages; results may be partial"
                    );
                    warn!("{note}");
                    return (items, Some(note));
                }
                current_url = next_str;
            }
        }
    }

    (items, None)
}

async fn list_accessible_repos(
    client: &Client,
    api_base: &str,
    base_origin: &Url,
    token: &str,
    max_pages: usize,
) -> (Vec<BitbucketRepo>, Option<String>) {
    list_paginated(
        client,
        format!("{api_base}/repositories?role=member&pagelen=100"),
        base_origin,
        token,
        "repository",
        max_pages,
        |item| BitbucketRepo {
            full_name: super::json_string(item, "full_name"),
            is_private: super::json_bool(item, "is_private").unwrap_or(false),
            slug: super::json_string(item, "slug"),
        },
    )
    .await
}

async fn list_workspace_permissions(
    client: &Client,
    api_base: &str,
    base_origin: &Url,
    token: &str,
    max_pages: usize,
) -> (Vec<BitbucketWorkspacePermission>, Option<String>) {
    list_paginated(
        client,
        format!("{api_base}/user/permissions/workspaces?pagelen=100"),
        base_origin,
        token,
        "workspace permission",
        max_pages,
        |item| {
            let workspace =
                item.get("workspace").filter(|w| w.is_object()).map(|w| BitbucketWorkspace {
                    slug: super::json_string(w, "slug"),
                    name: super::json_string(w, "name"),
                });
            BitbucketWorkspacePermission {
                permission: super::json_string(item, "permission"),
                workspace,
            }
        },
    )
    .await
}

fn derive_severity(
    workspace_perms: &[BitbucketWorkspacePermission],
    repos: &[BitbucketRepo],
) -> Severity {
    // Owner of any workspace is high severity.
    if workspace_perms.iter().any(|wp| wp.permission.as_deref() == Some("owner")) {
        return Severity::High;
    }

    if repos.iter().any(|r| r.is_private) {
        return Severity::Medium;
    }

    if workspace_perms.iter().any(|wp| wp.permission.as_deref() == Some("collaborator")) {
        return Severity::Medium;
    }

    Severity::Low
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param},
    };

    #[tokio::test]
    async fn records_workspace_permission_and_repo_failures_in_risk_notes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"username": "alice", "type": "user"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/permissions/workspaces"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repositories"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let result = map_access_from_token_at("bb-token", &server.uri(), 5).await.unwrap();
        assert!(
            result.risk_notes.iter().any(|n| n.contains("workspace permission enumeration failed")),
            "risk_notes: {:?}",
            result.risk_notes
        );
        assert!(
            result.risk_notes.iter().any(|n| n.contains("repository enumeration failed")),
            "risk_notes: {:?}",
            result.risk_notes
        );
        assert_eq!(super::super::assessment::assess_for_test(&result).coverage, "partial");
    }

    #[tokio::test]
    async fn rejects_cross_origin_next_url_and_caps_pagination() {
        let origin = MockServer::start().await;
        let second_origin = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"username": "alice", "type": "user"})),
            )
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/permissions/workspaces"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "values": [{"permission": "owner", "workspace": {"slug": "acme"}}],
                "next": format!("{}/steal", second_origin.uri())
            })))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/repositories"))
            .and(query_param("role", "member"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "values": [{"full_name": "acme/one", "is_private": true}],
                "next": format!("{}/repositories?page=2", origin.uri())
            })))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/repositories"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "values": [{"full_name": "acme/two", "is_private": false}],
                "next": format!("{}/repositories?page=3", origin.uri())
            })))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/steal"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"values": []})))
            .mount(&second_origin)
            .await;

        let result = map_access_from_token_at("bb-token", &origin.uri(), 2).await.unwrap();
        assert!(
            second_origin.received_requests().await.unwrap().is_empty(),
            "Bitbucket pagination must never follow cross-origin next URLs"
        );
        assert!(
            result.risk_notes.iter().any(|n| n.contains("different origin")),
            "risk_notes: {:?}",
            result.risk_notes
        );
        assert!(
            result.risk_notes.iter().any(|n| n.contains("stopped after 2 pages")),
            "risk_notes: {:?}",
            result.risk_notes
        );
        let repos: Vec<&str> = result
            .resources
            .iter()
            .filter(|r| r.resource_type == "repository")
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(repos, vec!["acme/one", "acme/two"]);
        assert_eq!(super::super::assessment::assess_for_test(&result).coverage, "partial");
    }
}
