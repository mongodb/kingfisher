use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{Client, Url, header};
use tracing::{debug, warn};

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    ResourceExposure, RoleBinding, Severity, build_recommendations, severity_to_str,
};

const DEFAULT_GITEA_API: &str = "https://gitea.com/api/v1/";
const LAST_USED_SOURCE: &str = "Gitea access token activity";
const ACTIVITY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ACTIVITY_PAGES: u32 = 5;
const ACTIVITY_PAGE_SIZE: usize = 50;
const MAX_ACTIVITY_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_ENUMERATION_PAGES: u32 = 50;
const ENUMERATION_PAGE_SIZE: u32 = 50;

struct GiteaActivityCredential {
    username: String,
    token_id: u64,
    audit_username: String,
    audit_password: String,
}

struct GiteaListedToken {
    id: u64,
    created_at: Option<String>,
    last_used_at: Option<String>,
    token_last_eight: Option<String>,
}

struct GiteaUser {
    login: String,
    full_name: Option<String>,
    email: Option<String>,
    avatar_url: Option<String>,
    is_admin: bool,
    created: Option<String>,
}

struct GiteaRepo {
    full_name: String,
    private: bool,
    permissions: Option<GiteaRepoPermissions>,
}

#[derive(Clone)]
struct GiteaRepoPermissions {
    admin: bool,
    push: bool,
    pull: bool,
}

struct GiteaOrg {
    username: Option<String>,
    full_name: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let path = args
        .credential_path
        .as_deref()
        .ok_or_else(|| anyhow!("Gitea access-map requires a validated token from scan results"))?;
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read Gitea token from {}", path.display()))?;
    let (token, api_url, activity) = parse_gitea_credentials(raw.trim())?;
    map_access_with_options(&token, &api_url, activity.as_ref()).await
}

fn parse_gitea_credentials(raw: &str) -> Result<(String, Url, Option<GiteaActivityCredential>)> {
    let (token, api_endpoint, activity) = if raw.starts_with('{') {
        let v: serde_json::Value = serde_json::from_slice(raw.as_bytes()).map_err(|_| {
            anyhow!("Invalid Gitea credential JSON; expected token and optional activity")
        })?;
        let token = super::json_string(&v, "token").ok_or_else(|| {
            anyhow!("Invalid Gitea credential JSON; expected token and optional activity")
        })?;
        let api_endpoint = super::json_string(&v, "api_endpoint");
        let activity = match v.get("activity").filter(|a| !a.is_null()) {
            Some(a) => Some(GiteaActivityCredential {
                username: super::json_string(a, "username").ok_or_else(|| {
                    anyhow!("Invalid Gitea credential JSON; expected token and optional activity")
                })?,
                token_id: super::json_u64(a, "token_id").ok_or_else(|| {
                    anyhow!("Invalid Gitea credential JSON; expected token and optional activity")
                })?,
                audit_username: super::json_string(a, "audit_username").ok_or_else(|| {
                    anyhow!("Invalid Gitea credential JSON; expected token and optional activity")
                })?,
                audit_password: super::json_string(a, "audit_password").ok_or_else(|| {
                    anyhow!("Invalid Gitea credential JSON; expected token and optional activity")
                })?,
            }),
            None => None,
        };
        (token, api_endpoint, activity)
    } else {
        (raw.to_owned(), None, None)
    };
    let endpoint = api_endpoint.as_deref().filter(|value| !value.trim().is_empty());
    let api_url = crate::provider_endpoints::access_map_api_url(
        "gitea",
        endpoint.unwrap_or(DEFAULT_GITEA_API),
    )?;
    if let Some(activity) = &activity {
        ensure!(
            endpoint.is_some() && api_url.scheme() == "https",
            "Gitea activity requires an explicit HTTPS api_endpoint"
        );
        ensure!(
            !matches!(activity.username.trim(), "" | "." | "..")
                && activity.token_id > 0
                && !activity.audit_username.trim().is_empty()
                && !activity.audit_username.contains(':')
                && !activity.audit_password.is_empty(),
            "Gitea activity requires username, a positive token_id, audit_username, and audit_password"
        );
    }
    Ok((token.trim().to_owned(), api_url, activity))
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, DEFAULT_GITEA_API).await
}

pub async fn map_access_from_token_at(token: &str, api_endpoint: &str) -> Result<AccessMapResult> {
    let api_url = crate::provider_endpoints::access_map_api_url("gitea", api_endpoint)?;
    map_access_with_options(token, &api_url, None).await
}

async fn map_access_with_options(
    token: &str,
    api_url: &Url,
    activity: Option<&GiteaActivityCredential>,
) -> Result<AccessMapResult> {
    map_access_with_options_and_limit(token, api_url, activity, MAX_ENUMERATION_PAGES).await
}

async fn map_access_with_options_and_limit(
    token: &str,
    api_url: &Url,
    activity: Option<&GiteaActivityCredential>,
    max_pages: u32,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("Gitea", Some(20))?;

    let observed_last_used =
        if let Some(config) = activity.filter(|config| config.audit_password != token) {
            // Gitea updates the PAT's usage during authentication, including mapper requests.
            fetch_token_last_used(&client, api_url, token, config).await
        } else {
            None
        };

    let user_val = super::send_for_json(
        client
            .get(api_url.join("user")?)
            .header(header::AUTHORIZATION, format!("token {token}"))
            .header(header::ACCEPT, "application/json"),
        "Gitea access-map: failed to fetch user info",
        "Gitea access-map: user lookup failed with",
        "Gitea access-map: invalid user JSON",
    )
    .await?;
    let user = GiteaUser {
        login: super::json_string(&user_val, "login")
            .ok_or_else(|| anyhow!("Gitea access-map: invalid user JSON"))?,
        full_name: super::json_string(&user_val, "full_name"),
        email: super::json_string(&user_val, "email"),
        avatar_url: super::json_string(&user_val, "avatar_url"),
        is_admin: super::json_bool(&user_val, "is_admin").unwrap_or(false),
        created: super::json_string(&user_val, "created"),
    };
    let last_used_at = observed_last_used.filter(|_| {
        activity.is_some_and(|config| user.login.eq_ignore_ascii_case(&config.username))
    });
    let provider_metadata = last_used_at.as_ref().map(|_| ProviderMetadata {
        credential_last_used_source: Some(LAST_USED_SOURCE.into()),
        ..ProviderMetadata::default()
    });

    let identity = AccessSummary {
        id: user.login.clone(),
        access_type: if user.is_admin { "admin".into() } else { "user".into() },
        project: None,
        tenant: None,
        account_id: None,
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();

    if user.is_admin {
        roles.push(RoleBinding {
            name: "site_admin".into(),
            source: "gitea".into(),
            permissions: vec!["site:admin".to_string()],
        });
        permissions.admin.push("site:admin".to_string());
        risk_notes.push("Token belongs to a Gitea site administrator".into());
    }

    // Enumerate organizations.
    let (orgs, org_note) = list_user_orgs(&client, api_url, token, max_pages).await;
    if let Some(note) = org_note {
        risk_notes.push(note);
    }

    for org in &orgs {
        let org_name = org
            .username
            .clone()
            .or_else(|| org.full_name.clone())
            .unwrap_or_else(|| "unknown_org".to_string());

        resources.push(ResourceExposure {
            resource_type: "organization".into(),
            name: org_name,
            permissions: vec!["org:member".to_string()],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Organization membership available to the token".into(),
        });
    }

    // Enumerate accessible repositories.
    let (repos, repo_note) = list_accessible_repos(&client, api_url, token, max_pages).await;
    if let Some(note) = repo_note {
        risk_notes.push(note);
    }

    for repo in &repos {
        let perms = repo.permissions.clone().unwrap_or(GiteaRepoPermissions {
            admin: false,
            push: false,
            pull: true,
        });

        let mut repo_perms = Vec::new();
        if perms.admin {
            repo_perms.push("repo:admin".to_string());
        }
        if perms.push {
            repo_perms.push("repo:write".to_string());
        }
        if perms.pull {
            repo_perms.push("repo:read".to_string());
        }

        let risk = if perms.admin {
            Severity::High
        } else if perms.push {
            Severity::Medium
        } else {
            Severity::Low
        };

        let reason = if repo.private {
            "Accessible private repository".to_string()
        } else {
            "Accessible public repository".to_string()
        };

        resources.push(ResourceExposure {
            resource_type: "repository".into(),
            name: repo.full_name.clone(),
            permissions: repo_perms.clone(),
            risk: severity_to_str(risk).to_string(),
            reason,
        });

        if perms.admin {
            permissions.admin.push("repo:admin".to_string());
        } else if perms.push {
            permissions.risky.push("repo:write".to_string());
        } else if perms.pull {
            permissions.read_only.push("repo:read".to_string());
        }
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&user, &repos);

    if repos.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: user.login.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Gitea account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any repositories".into());
    }

    let user_display_name = user
        .full_name
        .clone()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| Some(user.login.clone()));

    Ok(AccessMapResult {
        cloud: "gitea".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: user_display_name,
            username: Some(user.login.clone()),
            account_type: Some(if user.is_admin {
                "admin".to_string()
            } else {
                "user".to_string()
            }),
            company: None,
            location: None,
            email: user.email.clone().filter(|v| !v.trim().is_empty()),
            url: user.avatar_url.clone().filter(|v| !v.trim().is_empty()),
            token_type: None,
            created_at: user.created.clone(),
            last_used_at,
            expires_at: None,
            user_id: Some(user.login),
            scopes: Vec::new(),
        }),
        provider_metadata,
        fingerprint: None,
    })
}

async fn fetch_token_last_used(
    client: &Client,
    api_url: &Url,
    token: &str,
    config: &GiteaActivityCredential,
) -> Option<String> {
    match tokio::time::timeout(
        ACTIVITY_TIMEOUT,
        read_token_activity(client, api_url, token, config),
    )
    .await
    {
        Ok(Ok(last_used_at)) => last_used_at,
        Ok(Err(err)) => {
            debug!("Gitea access-map: token activity unavailable: {err}");
            None
        }
        Err(_) => {
            debug!("Gitea access-map: token activity lookup timed out");
            None
        }
    }
}

async fn read_token_activity(
    client: &Client,
    api_url: &Url,
    token: &str,
    config: &GiteaActivityCredential,
) -> Result<Option<String>> {
    let mut endpoint = api_url.clone();
    endpoint
        .path_segments_mut()
        .map_err(|()| anyhow!("Invalid Gitea activity endpoint"))?
        .pop_if_empty()
        .extend(["users", &config.username, "tokens"]);

    let mut entries_seen = 0;
    for page in 1..=MAX_ACTIVITY_PAGES {
        let mut response = client
            .get(endpoint.clone())
            .query(&[("limit", ACTIVITY_PAGE_SIZE.to_string()), ("page", page.to_string())])
            .basic_auth(&config.audit_username, Some(&config.audit_password))
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .context("Gitea token activity request failed")?;
        let status = response.status();
        ensure!(status.is_success(), "Gitea token activity lookup returned HTTP {status}");

        let total = response
            .headers()
            .get("x-total-count")
            .and_then(|value| value.to_str().ok().and_then(|value| value.parse::<usize>().ok()));
        let mut bytes = Vec::new();
        while let Some(chunk) =
            response.chunk().await.context("Could not read Gitea token activity")?
        {
            ensure!(
                chunk.len() <= MAX_ACTIVITY_RESPONSE_BYTES.saturating_sub(bytes.len()),
                "Gitea token activity response exceeded its size limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        let val = super::parse_json_value(&bytes, "Invalid Gitea token activity JSON")?;
        let arr = val.as_array().ok_or_else(|| anyhow!("Invalid Gitea token activity JSON"))?;
        let mut entries = Vec::with_capacity(arr.len());
        for item in arr {
            entries.push(GiteaListedToken {
                id: super::json_u64(item, "id")
                    .ok_or_else(|| anyhow!("Invalid Gitea token activity JSON"))?,
                created_at: super::json_string(item, "created_at"),
                last_used_at: super::json_string(item, "last_used_at"),
                token_last_eight: super::json_string(item, "token_last_eight"),
            });
        }
        if let Some(entry) = entries.iter().find(|entry| entry.id == config.token_id) {
            return Ok(gitea_last_used(entry, token));
        }
        entries_seen += entries.len();
        if entries.is_empty()
            || total.map_or(entries.len() < ACTIVITY_PAGE_SIZE, |total| entries_seen >= total)
        {
            break;
        }
    }
    Ok(None)
}

fn gitea_last_used(entry: &GiteaListedToken, token: &str) -> Option<String> {
    // Verify the suffix when present, but never use a suffix to select an inventory row.
    if entry
        .token_last_eight
        .as_deref()
        .filter(|suffix| !suffix.is_empty())
        .is_some_and(|suffix| suffix.len() != 8 || !token.ends_with(suffix))
    {
        return None;
    }
    let last_used = crate::util::parse_rfc3339_timestamp(entry.last_used_at.as_deref()?)?;
    let created = entry.created_at.as_deref().and_then(crate::util::parse_rfc3339_timestamp);
    // Gitea initializes the token's updated time at creation, before any use.
    if last_used.as_second() <= 0 || created.is_some_and(|created| last_used <= created) {
        return None;
    }
    Some(crate::util::format_rfc3339_auto_si(last_used))
}

async fn list_accessible_repos(
    client: &Client,
    api_url: &Url,
    token: &str,
    max_pages: u32,
) -> (Vec<GiteaRepo>, Option<String>) {
    let mut repos = Vec::new();
    let max_pages = max_pages.max(1);

    for page in 1..=max_pages {
        let mut url = match api_url.join("user/repos") {
            Ok(url) => url,
            Err(err) => {
                let note = format!("Gitea repository enumeration failed: invalid URL: {err}");
                warn!("{note}");
                return (repos, Some(note));
            }
        };
        url.query_pairs_mut()
            .append_pair("limit", &ENUMERATION_PAGE_SIZE.to_string())
            .append_pair("page", &page.to_string());

        let req = client
            .get(url)
            .header(header::AUTHORIZATION, format!("token {token}"))
            .header(header::ACCEPT, "application/json");
        let (status, headers, body) = match super::send_for_bytes(
            req,
            "Gitea access-map: failed to list repositories",
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let note = if page == 1 {
                    format!("Gitea repository enumeration failed: {err}")
                } else {
                    format!(
                        "Gitea repository enumeration stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (repos, Some(note));
            }
        };
        if !status.is_success() {
            let note = if page == 1 {
                format!("Gitea repository enumeration failed with HTTP {status}")
            } else {
                format!(
                    "Gitea repository enumeration stopped on page {page} with HTTP {status}; results are partial"
                )
            };
            warn!("{note}");
            return (repos, Some(note));
        }

        let total = headers
            .get("x-total-count")
            .and_then(|value| value.to_str().ok().and_then(|value| value.parse::<usize>().ok()));

        let val = match super::parse_json_value(&body, "Gitea access-map: invalid repository JSON")
        {
            Ok(val) => val,
            Err(err) => {
                let note = if page == 1 {
                    format!("Gitea repository enumeration failed: {err}")
                } else {
                    format!(
                        "Gitea repository enumeration stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (repos, Some(note));
            }
        };
        let Some(arr) = val.as_array() else {
            let note = if page == 1 {
                "Gitea repository enumeration failed: invalid repository JSON".to_string()
            } else {
                format!(
                    "Gitea repository enumeration stopped on page {page}: invalid repository JSON; results are partial"
                )
            };
            warn!("{note}");
            return (repos, Some(note));
        };
        let count = arr.len();
        let mut page_repos = Vec::with_capacity(count);
        for item in arr {
            let (Some(full_name), Some(private)) =
                (super::json_string(item, "full_name"), super::json_bool(item, "private"))
            else {
                let note = if page == 1 {
                    "Gitea repository enumeration failed: invalid repository JSON".to_string()
                } else {
                    format!(
                        "Gitea repository enumeration stopped on page {page}: invalid repository JSON; results are partial"
                    )
                };
                warn!("{note}");
                return (repos, Some(note));
            };
            let permissions =
                item.get("permissions").filter(|p| p.is_object()).map(|p| GiteaRepoPermissions {
                    admin: super::json_bool(p, "admin").unwrap_or(false),
                    push: super::json_bool(p, "push").unwrap_or(false),
                    pull: super::json_bool(p, "pull").unwrap_or(false),
                });
            page_repos.push(GiteaRepo { full_name, private, permissions });
        }
        repos.extend(page_repos);

        if count == 0
            || total.map_or(count < ENUMERATION_PAGE_SIZE as usize, |total| repos.len() >= total)
        {
            return (repos, None);
        }
        if page == max_pages {
            let note = format!(
                "Gitea repository enumeration stopped after {max_pages} pages; results may be partial"
            );
            warn!("{note}");
            return (repos, Some(note));
        }
    }

    (repos, None)
}

async fn list_user_orgs(
    client: &Client,
    api_url: &Url,
    token: &str,
    max_pages: u32,
) -> (Vec<GiteaOrg>, Option<String>) {
    let mut orgs = Vec::new();
    let max_pages = max_pages.max(1);

    for page in 1..=max_pages {
        let mut url = match api_url.join("user/orgs") {
            Ok(url) => url,
            Err(err) => {
                let note = format!("Gitea organization enumeration failed: invalid URL: {err}");
                warn!("{note}");
                return (orgs, Some(note));
            }
        };
        url.query_pairs_mut()
            .append_pair("limit", &ENUMERATION_PAGE_SIZE.to_string())
            .append_pair("page", &page.to_string());

        let req = client
            .get(url)
            .header(header::AUTHORIZATION, format!("token {token}"))
            .header(header::ACCEPT, "application/json");
        let (status, headers, body) = match super::send_for_bytes(
            req,
            "Gitea access-map: failed to list organizations",
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let note = if page == 1 {
                    format!("Gitea organization enumeration failed: {err}")
                } else {
                    format!(
                        "Gitea organization enumeration stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (orgs, Some(note));
            }
        };
        if !status.is_success() {
            let note = if page == 1 {
                format!("Gitea organization enumeration failed with HTTP {status}")
            } else {
                format!(
                    "Gitea organization enumeration stopped on page {page} with HTTP {status}; results are partial"
                )
            };
            warn!("{note}");
            return (orgs, Some(note));
        }

        let total = headers
            .get("x-total-count")
            .and_then(|value| value.to_str().ok().and_then(|value| value.parse::<usize>().ok()));

        let val = match super::parse_json_value(&body, "Gitea access-map: invalid org JSON") {
            Ok(val) => val,
            Err(err) => {
                let note = if page == 1 {
                    format!("Gitea organization enumeration failed: {err}")
                } else {
                    format!(
                        "Gitea organization enumeration stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (orgs, Some(note));
            }
        };
        let Some(arr) = val.as_array() else {
            let note = if page == 1 {
                "Gitea organization enumeration failed: invalid org JSON".to_string()
            } else {
                format!(
                    "Gitea organization enumeration stopped on page {page}: invalid org JSON; results are partial"
                )
            };
            warn!("{note}");
            return (orgs, Some(note));
        };
        let count = arr.len();
        for item in arr {
            orgs.push(GiteaOrg {
                username: super::json_string(item, "username"),
                full_name: super::json_string(item, "full_name"),
            });
        }

        if count == 0
            || total.map_or(count < ENUMERATION_PAGE_SIZE as usize, |total| orgs.len() >= total)
        {
            return (orgs, None);
        }
        if page == max_pages {
            let note = format!(
                "Gitea organization enumeration stopped after {max_pages} pages; results may be partial"
            );
            warn!("{note}");
            return (orgs, Some(note));
        }
    }

    (orgs, None)
}

fn derive_severity(user: &GiteaUser, repos: &[GiteaRepo]) -> Severity {
    if user.is_admin {
        return Severity::Critical;
    }

    let mut severity = Severity::Low;
    for repo in repos {
        let perms = repo.permissions.as_ref();
        if perms.is_some_and(|p| p.admin) {
            return Severity::High;
        }
        if perms.is_some_and(|p| p.push) {
            severity = Severity::Medium;
        }
    }
    severity
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    #[tokio::test]
    async fn enterprise_mapping_keeps_the_api_prefix() {
        let server = MockServer::start().await;
        for (resource, body) in [
            ("user", json!({ "login": "member" })),
            ("user/repos", json!([])),
            ("user/orgs", json!([])),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/team/api/v1/{resource}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let result =
            map_access_from_token_at("test-token", &format!("{}/team/api/v1", server.uri()))
                .await
                .unwrap();
        assert_eq!(result.identity.id, "member");
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[test]
    fn observer_credentials_require_an_explicit_https_instance() {
        let activity = json!({
            "username": "member", "token_id": 42,
            "audit_username": "observer", "audit_password": "abc"
        });
        for (endpoint, enabled) in [
            (None, false),
            (Some("http://gitea.example.test"), false),
            (Some("https://gitea.example.test/team"), true),
        ] {
            let raw =
                json!({"token": "test-token", "api_endpoint": endpoint, "activity": activity});
            let parsed = parse_gitea_credentials(&raw.to_string());
            if enabled {
                assert!(parsed.unwrap().2.is_some());
            } else {
                assert!(
                    matches!(parsed, Err(err) if err.to_string().contains("explicit HTTPS api_endpoint"))
                );
            }
        }
        let (token, _, config) = parse_gitea_credentials("test-token").unwrap();
        assert_eq!(token, "test-token");
        assert!(config.is_none());
    }

    #[test]
    fn rejects_malformed_activity_configuration() {
        for activity in [
            json!("malformed"),
            json!({
                "username": "member", "token_id": 0,
                "audit_username": "observer", "audit_password": "abc"
            }),
        ] {
            let raw = json!({
                "token": "test-token",
                "api_endpoint": "https://gitea.example.test",
                "activity": activity,
            });
            assert!(parse_gitea_credentials(&raw.to_string()).is_err());
        }
    }

    #[tokio::test]
    async fn reads_exact_token_before_mapping_and_checks_the_owner() {
        let config = GiteaActivityCredential {
            username: "member".into(),
            token_id: 42,
            audit_username: "observer".into(),
            audit_password: "abc".into(),
        };
        let readout = |last_used: &str| {
            ResponseTemplate::new(200).set_body_json(json!([
                {"id": 41, "token_last_eight": "12345678", "last_used_at": "2025-03-01T00:00:00Z"},
                {"id": 42, "token_last_eight": "12345678", "created_at": "2025-01-01T00:00:00Z", "last_used_at": last_used},
            ]))
        };
        let date = "2025-02-01T08:00:00+02:00";
        let activity_path = "/team/api/v1/users/member/tokens";
        for (owner, response, expected) in [
            ("Member", readout(date), Some("2025-02-01T06:00:00Z")),
            ("unrelated-user", readout(date), None),
            ("Member", readout("2025-01-01T00:00:00Z"), None),
            ("Member", ResponseTemplate::new(403), None),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(activity_path))
                .and(header("authorization", "Basic b2JzZXJ2ZXI6YWJj"))
                .and(query_param("page", "1"))
                .respond_with(response)
                .expect(1)
                .mount(&server)
                .await;
            for (route, value) in [
                ("user", json!({ "login": owner })),
                ("user/orgs", json!([])),
                ("user/repos", json!([])),
            ] {
                Mock::given(method("GET"))
                    .and(path(format!("/team/api/v1/{route}")))
                    .and(header("authorization", "token fake-token-12345678"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(value))
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            let api_url = Url::parse(&format!("{}/team/api/v1/", server.uri())).unwrap();
            let result = map_access_with_options("fake-token-12345678", &api_url, Some(&config))
                .await
                .unwrap();
            assert_eq!(result.identity.id, owner);
            assert_eq!(result.token_details.unwrap().last_used_at.as_deref(), expected);
            assert_eq!(
                result
                    .provider_metadata
                    .and_then(|metadata| metadata.credential_last_used_source)
                    .as_deref(),
                expected.map(|_| LAST_USED_SOURCE)
            );
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests[0].url.path(), activity_path);
            assert_eq!(requests[1].url.path(), "/team/api/v1/user");
        }
    }

    #[tokio::test]
    async fn records_org_and_repo_enumeration_failures_and_page_caps_in_risk_notes() {
        // Case 1: Page 1 org (403) and repo (500) failures persist in risk_notes.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"login": "alice"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user/orgs"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user/repos"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let api_url = Url::parse(&format!("{}/api/v1/", server.uri())).unwrap();
        let failed =
            map_access_with_options_and_limit("test-token", &api_url, None, 5).await.unwrap();
        assert!(
            failed.risk_notes.iter().any(|n| n.contains("organization enumeration failed")),
            "risk_notes: {:?}",
            failed.risk_notes
        );
        assert!(
            failed.risk_notes.iter().any(|n| n.contains("repository enumeration failed")),
            "risk_notes: {:?}",
            failed.risk_notes
        );
        assert_eq!(super::super::assessment::assess_for_test(&failed).coverage, "partial");

        // Case 2: Page 2 failure preserves page 1 repos; page cap stops cleanly.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"login": "alice"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user/orgs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;
        let full_page: Vec<serde_json::Value> = (0..ENUMERATION_PAGE_SIZE)
            .map(|i| json!({"full_name": format!("acme/repo-{i}"), "private": false}))
            .collect();
        Mock::given(method("GET"))
            .and(path("/api/v1/user/repos"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full_page.clone()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user/repos"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;

        let api_url = Url::parse(&format!("{}/api/v1/", server.uri())).unwrap();
        let partial =
            map_access_with_options_and_limit("test-token", &api_url, None, 5).await.unwrap();
        assert_eq!(
            partial.resources.iter().filter(|r| r.resource_type == "repository").count(),
            ENUMERATION_PAGE_SIZE as usize
        );
        assert!(partial.risk_notes.iter().any(|n| n.contains("stopped on page 2")));

        // Case 3: Page cap at 1 page stops with a cap note.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"login": "alice"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user/orgs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/user/repos"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full_page))
            .expect(1)
            .mount(&server)
            .await;

        let api_url = Url::parse(&format!("{}/api/v1/", server.uri())).unwrap();
        let capped =
            map_access_with_options_and_limit("test-token", &api_url, None, 1).await.unwrap();
        assert!(capped.risk_notes.iter().any(|n| n.contains("stopped after 1 pages")));
        assert_eq!(super::super::assessment::assess_for_test(&capped).coverage, "partial");
    }
}
