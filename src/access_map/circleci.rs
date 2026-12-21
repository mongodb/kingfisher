use std::collections::HashSet;

use anyhow::{Result, anyhow};
use reqwest::{Client, Url, header};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const CIRCLECI_API: &str = "https://circleci.com";
const MAX_PIPELINE_PAGES: usize = 50;

struct CircleCiUser {
    id: Option<String>,
    login: Option<String>,
    name: Option<String>,
    email: Option<String>,
}

struct CircleCiCollaboration {
    vcs_type: Option<String>,
    name: Option<String>,
    slug: Option<String>,
}

struct CircleCiPipeline {
    id: Option<String>,
    project_slug: Option<String>,
}

struct CircleCiProject {
    vcs_type: Option<String>,
    username: Option<String>,
    reponame: Option<String>,
    vcs_url: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "CircleCI token",
        "CircleCI access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, CIRCLECI_API).await
}

async fn map_access_from_token_at(token: &str, api_base: &str) -> Result<AccessMapResult> {
    map_access_from_token_at_with_limit(token, api_base, MAX_PIPELINE_PAGES).await
}

async fn map_access_from_token_at_with_limit(
    token: &str,
    api_base: &str,
    max_pipeline_pages: usize,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("CircleCI", None)?;
    let api_base = api_base.trim_end_matches('/');

    let user = match fetch_user(&client, api_base, token).await {
        Ok(user) => user,
        Err(user_err) => {
            // Project tokens (`CCIPRJ_...` and legacy 40-hex project tokens) are not
            // accepted by `/api/v2/me`; fall back to `/api/v1.1/projects`.
            if let Ok(projects) = list_projects(&client, api_base, token).await {
                return Ok(build_project_token_result(projects));
            }
            return Err(user_err);
        }
    };

    let username = user
        .login
        .clone()
        .or_else(|| user.name.clone())
        .or_else(|| user.email.clone())
        .unwrap_or_else(|| "circleci_user".to_string());

    let identity = AccessSummary {
        id: username.clone(),
        access_type: "user".into(),
        project: None,
        tenant: None,
        account_id: user.id.clone(),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();

    let collaborations = match list_collaborations(&client, api_base, token).await {
        Ok(collaborations) => collaborations,
        Err(err) => {
            warn!("CircleCI access-map: collaboration enumeration failed: {err}");
            risk_notes.push(format!("CircleCI collaboration enumeration failed: {err}"));
            Vec::new()
        }
    };

    for collab in &collaborations {
        let org_name = collab
            .slug
            .clone()
            .or_else(|| collab.name.clone())
            .unwrap_or_else(|| "unknown_org".to_string());

        let vcs = collab.vcs_type.as_deref().unwrap_or("unknown");

        let role = RoleBinding {
            name: format!("collaborator:{org_name}"),
            source: "circleci".into(),
            permissions: vec![format!("vcs:{vcs}"), "collaboration:member".to_string()],
        };
        roles.push(role);

        permissions.risky.push(format!("collaboration:{org_name}"));

        resources.push(ResourceExposure {
            resource_type: "organization".into(),
            name: org_name.clone(),
            permissions: vec![format!("vcs:{vcs}"), "collaboration:member".to_string()],
            risk: severity_to_str(if collaborations.len() > 3 {
                Severity::High
            } else {
                Severity::Medium
            })
            .to_string(),
            reason: format!("CircleCI organization collaboration via {vcs}"),
        });
    }

    let (pipelines, pipeline_note) =
        list_pipelines(&client, api_base, token, max_pipeline_pages).await;
    if let Some(note) = pipeline_note {
        risk_notes.push(note);
    }

    for pipeline in &pipelines {
        let pipeline_name = pipeline
            .project_slug
            .clone()
            .or_else(|| pipeline.id.clone())
            .unwrap_or_else(|| "unknown_pipeline".to_string());

        resources.push(ResourceExposure {
            resource_type: "pipeline".into(),
            name: pipeline_name.clone(),
            permissions: vec!["pipeline:read".to_string()],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Recent pipeline accessible with this token".to_string(),
        });
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&collaborations);

    if collaborations.is_empty() && pipelines.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "CircleCI account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any collaborations or pipelines".into());
    }

    Ok(AccessMapResult {
        cloud: "circleci".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: user.name.clone(),
            username: user.login.clone(),
            account_type: None,
            company: None,
            location: None,
            email: user.email.clone(),
            url: None,
            token_type: Some("personal".into()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: user.id,
            scopes: Vec::new(),
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

fn build_project_token_result(projects: Vec<CircleCiProject>) -> AccessMapResult {
    let mut roles = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut risk_notes = Vec::new();
    let mut first_project = None;
    let mut first_url = None;

    for project in &projects {
        let vcs = project.vcs_type.as_deref().unwrap_or("unknown");
        let slug = match (project.username.as_deref(), project.reponame.as_deref()) {
            (Some(user), Some(repo)) => format!("{vcs}/{user}/{repo}"),
            (_, Some(repo)) => repo.to_string(),
            _ => project.vcs_url.clone().unwrap_or_else(|| "unknown_project".to_string()),
        };
        if first_project.is_none() {
            first_project = Some(slug.clone());
            first_url = project.vcs_url.clone();
        }
        roles.push(RoleBinding {
            name: format!("project-token:{slug}"),
            source: "circleci".into(),
            permissions: vec![
                format!("vcs:{vcs}"),
                "project:read".to_string(),
                "project:build".to_string(),
            ],
        });
        permissions.risky.push(format!("project:{slug}"));
        resources.push(ResourceExposure {
            resource_type: "project".into(),
            name: slug,
            permissions: vec![
                format!("vcs:{vcs}"),
                "project:read".to_string(),
                "project:build".to_string(),
            ],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: format!("CircleCI project accessible via project token ({vcs})"),
        });
    }

    permissions.sort_and_dedup();
    let severity = if projects.is_empty() { Severity::Low } else { Severity::Medium };
    if projects.is_empty() {
        risk_notes.push("CircleCI project token authenticated but returned no projects".into());
    }

    AccessMapResult {
        cloud: "circleci".into(),
        identity: AccessSummary {
            id: first_project.clone().unwrap_or_else(|| "circleci_project_token".to_string()),
            access_type: "project_token".into(),
            project: first_project,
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
            account_type: None,
            company: None,
            location: None,
            email: None,
            url: first_url,
            token_type: Some("project_token".into()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: None,
            scopes: Vec::new(),
        }),
        provider_metadata: None,
        fingerprint: None,
    }
}

async fn fetch_user(client: &Client, api_base: &str, token: &str) -> Result<CircleCiUser> {
    let v = super::send_for_json(
        client
            .get(format!("{api_base}/api/v2/me"))
            .header("Circle-Token", token)
            .header(header::ACCEPT, "application/json"),
        "CircleCI access-map: failed to fetch user info",
        "CircleCI access-map: user lookup failed with",
        "CircleCI access-map: invalid user JSON",
    )
    .await?;
    Ok(CircleCiUser {
        id: super::json_string(&v, "id"),
        login: super::json_string(&v, "login"),
        name: super::json_string(&v, "name"),
        email: super::json_string(&v, "email"),
    })
}

async fn list_projects(
    client: &Client,
    api_base: &str,
    token: &str,
) -> Result<Vec<CircleCiProject>> {
    let v = super::send_for_json(
        client
            .get(format!("{api_base}/api/v1.1/projects"))
            .header("Circle-Token", token)
            .header(header::ACCEPT, "application/json"),
        "CircleCI access-map: failed to list projects",
        "CircleCI access-map: project lookup failed with",
        "CircleCI access-map: invalid projects JSON",
    )
    .await?;
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("CircleCI access-map: expected projects array"))?;
    Ok(arr
        .iter()
        .map(|p| CircleCiProject {
            vcs_type: super::json_string(p, "vcs_type"),
            username: super::json_string(p, "username"),
            reponame: super::json_string(p, "reponame"),
            vcs_url: super::json_string(p, "vcs_url"),
        })
        .collect())
}

async fn list_collaborations(
    client: &Client,
    api_base: &str,
    token: &str,
) -> Result<Vec<CircleCiCollaboration>> {
    let v = super::send_for_json(
        client
            .get(format!("{api_base}/api/v2/me/collaborations"))
            .header("Circle-Token", token)
            .header(header::ACCEPT, "application/json"),
        "CircleCI access-map: failed to list collaborations",
        "CircleCI access-map: collaboration enumeration failed with",
        "CircleCI access-map: invalid collaborations JSON",
    )
    .await?;
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("CircleCI access-map: expected collaborations array"))?;
    Ok(arr
        .iter()
        .map(|c| CircleCiCollaboration {
            vcs_type: super::json_string(c, "vcs_type"),
            name: super::json_string(c, "name"),
            slug: super::json_string(c, "slug"),
        })
        .collect())
}

async fn list_pipelines(
    client: &Client,
    api_base: &str,
    token: &str,
    max_pages: usize,
) -> (Vec<CircleCiPipeline>, Option<String>) {
    let mut pipelines = Vec::new();
    let mut page_token: Option<String> = None;
    let mut seen_tokens = HashSet::new();
    let max_pages = max_pages.max(1);

    for page in 1..=max_pages {
        let mut url = match Url::parse(&format!("{api_base}/api/v2/pipeline")) {
            Ok(url) => url,
            Err(err) => {
                let note = format!("CircleCI pipeline enumeration failed: invalid URL: {err}");
                warn!("{note}");
                return (pipelines, Some(note));
            }
        };
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("mine", "true");
            if let Some(ref next_token) = page_token {
                pairs.append_pair("page-token", next_token);
            }
        }

        let v = match super::send_for_json(
            client
                .get(url)
                .header("Circle-Token", token)
                .header(header::ACCEPT, "application/json"),
            "CircleCI access-map: failed to list pipelines",
            "CircleCI access-map: pipeline enumeration failed with",
            "CircleCI access-map: invalid pipelines JSON",
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                let note = if page == 1 {
                    format!("CircleCI pipeline enumeration failed: {err}")
                } else {
                    format!(
                        "CircleCI pipeline enumeration stopped on page {page}: {err}; results are partial"
                    )
                };
                warn!("{note}");
                return (pipelines, Some(note));
            }
        };

        let Some(items) = v.get("items").and_then(serde_json::Value::as_array) else {
            let note = if page == 1 {
                "CircleCI pipeline enumeration failed: response missing items array".to_string()
            } else {
                format!(
                    "CircleCI pipeline enumeration stopped on page {page}: response missing items array; results are partial"
                )
            };
            warn!("{note}");
            return (pipelines, Some(note));
        };

        for p in items {
            pipelines.push(CircleCiPipeline {
                id: super::json_string(p, "id"),
                project_slug: super::json_string(p, "project_slug"),
            });
        }

        let next_page_token =
            super::json_string(&v, "next_page_token").filter(|value| !value.is_empty());

        match next_page_token {
            None => return (pipelines, None),
            Some(next) => {
                if !seen_tokens.insert(next.clone()) {
                    let note = "CircleCI pipeline enumeration stopped after detecting a repeated next_page_token; results may be partial".to_string();
                    warn!("{note}");
                    return (pipelines, Some(note));
                }
                if page == max_pages {
                    let note = format!(
                        "CircleCI pipeline enumeration stopped after {max_pages} pages; results may be partial"
                    );
                    warn!("{note}");
                    return (pipelines, Some(note));
                }
                page_token = Some(next);
            }
        }
    }

    (pipelines, None)
}

fn derive_severity(collaborations: &[CircleCiCollaboration]) -> Severity {
    if collaborations.len() > 5 {
        return Severity::High;
    }

    if !collaborations.is_empty() {
        return Severity::Medium;
    }

    Severity::Low
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param, query_param_is_missing},
    };

    #[tokio::test]
    async fn maps_project_token_when_me_endpoint_rejects_it() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me"))
            .and(header("Circle-Token", "CCIPRJ_test_project_token"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1.1/projects"))
            .and(header("Circle-Token", "CCIPRJ_test_project_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "vcs_type": "github",
                    "username": "acme",
                    "reponame": "payments",
                    "vcs_url": "https://github.com/acme/payments"
                }
            ])))
            .mount(&server)
            .await;

        let result =
            map_access_from_token_at("CCIPRJ_test_project_token", &server.uri()).await.unwrap();
        assert_eq!(result.cloud, "circleci");
        assert_eq!(result.identity.access_type, "project_token");
        assert_eq!(result.identity.project.as_deref(), Some("github/acme/payments"));
        assert!(matches!(result.severity, Severity::Medium));
        assert_eq!(result.resources.len(), 1);
        assert_eq!(result.resources[0].resource_type, "project");
        assert_eq!(result.resources[0].name, "github/acme/payments");
    }

    #[tokio::test]
    async fn does_not_forward_circle_token_across_cross_origin_redirect() {
        let origin = MockServer::start().await;
        let second_origin = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/api/v2/me"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/steal", second_origin.uri())),
            )
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1.1/projects"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/steal", second_origin.uri())),
            )
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/steal"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&second_origin)
            .await;

        let err = map_access_from_token_at("circle-secret-token", &origin.uri())
            .await
            .expect_err("redirect response must not succeed");
        assert!(err.to_string().contains("302"), "unexpected error: {err}");
        assert!(
            second_origin.received_requests().await.unwrap().is_empty(),
            "Circle-Token must never reach a redirected origin"
        );
    }

    #[tokio::test]
    async fn paginates_pipelines_across_multiple_pages() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me"))
            .and(header("Circle-Token", "personal-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "user-1",
                "login": "alice",
                "name": "Alice"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me/collaborations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"vcs_type": "github", "name": "Acme", "slug": "gh/acme"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pipeline"))
            .and(query_param("mine", "true"))
            .and(query_param_is_missing("page-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{"id": "p1", "project_slug": "gh/acme/api"}],
                "next_page_token": "tok-page-2"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pipeline"))
            .and(query_param("mine", "true"))
            .and(query_param("page-token", "tok-page-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{"id": "p2", "project_slug": "gh/acme/web"}],
                "next_page_token": null
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result =
            map_access_from_token_at_with_limit("personal-token", &server.uri(), 10).await.unwrap();
        let pipelines: Vec<&str> = result
            .resources
            .iter()
            .filter(|r| r.resource_type == "pipeline")
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(pipelines, vec!["gh/acme/api", "gh/acme/web"]);
        assert!(result.risk_notes.is_empty(), "unexpected risk_notes: {:?}", result.risk_notes);
    }

    #[tokio::test]
    async fn records_partial_coverage_on_pipeline_cap_and_enumeration_failures() {
        // Case 1: Page cap stops traversal and persists partial note.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "u1", "login": "alice"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me/collaborations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pipeline"))
            .and(query_param_is_missing("page-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{"id": "p1", "project_slug": "gh/acme/one"}],
                "next_page_token": "tok-2"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pipeline"))
            .and(query_param("page-token", "tok-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{"id": "p2", "project_slug": "gh/acme/two"}],
                "next_page_token": "tok-3"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let capped =
            map_access_from_token_at_with_limit("personal-token", &server.uri(), 2).await.unwrap();
        let pipelines: Vec<&str> = capped
            .resources
            .iter()
            .filter(|r| r.resource_type == "pipeline")
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(pipelines, vec!["gh/acme/one", "gh/acme/two"]);
        assert!(capped.risk_notes.iter().any(|n| n.contains("stopped after 2 pages")));
        assert_eq!(super::super::assessment::assess_for_test(&capped).coverage, "partial");

        // Case 2: Page 2 failure preserves page 1 pipelines and persists error note.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "u1", "login": "alice"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/me/collaborations"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pipeline"))
            .and(query_param_is_missing("page-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{"id": "p1", "project_slug": "gh/acme/kept"}],
                "next_page_token": "tok-2"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/pipeline"))
            .and(query_param("page-token", "tok-2"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;

        let partial =
            map_access_from_token_at_with_limit("personal-token", &server.uri(), 5).await.unwrap();
        assert!(partial.resources.iter().any(|r| r.name == "gh/acme/kept"));
        assert!(partial.risk_notes.iter().any(|n| n.contains("collaboration enumeration failed")));
        assert!(partial.risk_notes.iter().any(|n| n.contains("stopped on page 2")));
        assert_eq!(super::super::assessment::assess_for_test(&partial).coverage, "partial");
    }
}
