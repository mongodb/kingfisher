use anyhow::{Result, anyhow};
use reqwest::{Client, Url, header};
use std::collections::BTreeSet;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const HUGGINGFACE_API: &str = "https://huggingface.co/api";

struct HfOrg {
    name: Option<String>,
    role_in_org: Option<String>,
}

#[derive(Clone)]
struct HfResource {
    id: String,
    resource_type: String,
    visibility: String,
    storage: Option<u64>,
}

fn parse_hf_resource(v: &serde_json::Value) -> Result<HfResource> {
    Ok(HfResource {
        id: super::json_string(v, "id")
            .ok_or_else(|| anyhow!("Hugging Face access-map: invalid unified resource JSON"))?,
        resource_type: super::json_string(v, "type")
            .ok_or_else(|| anyhow!("Hugging Face access-map: invalid unified resource JSON"))?,
        visibility: super::json_string(v, "visibility")
            .ok_or_else(|| anyhow!("Hugging Face access-map: invalid unified resource JSON"))?,
        storage: super::json_u64(v, "storage"),
    })
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Hugging Face token",
        "Hugging Face access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Hugging Face", None)?;

    // Hugging Face documents this identity/token-role schema in its Hub OpenAPI document and in
    // the Apache-2.0 huggingface_hub SDK:
    // https://huggingface.co/.well-known/openapi.json
    // https://github.com/huggingface/huggingface_hub/blob/v0.24.3/src/huggingface_hub/hf_api.py
    let whoami = super::bearer_get_json(
        &client,
        &format!("{HUGGINGFACE_API}/whoami-v2"),
        token,
        "Hugging Face access-map: failed to fetch whoami",
        "Hugging Face access-map: whoami failed with",
        "Hugging Face access-map: invalid whoami JSON",
    )
    .await?;

    let whoami_name = super::json_string(&whoami, "name");
    let whoami_full_name = super::json_string(&whoami, "fullname");
    let whoami_email = super::json_string(&whoami, "email");
    let whoami_type = super::json_string(&whoami, "type");
    let whoami_orgs: Vec<HfOrg> = super::json_array(&whoami, "orgs")
        .iter()
        .map(|o| HfOrg {
            name: super::json_string(o, "name"),
            role_in_org: super::json_string(o, "roleInOrg"),
        })
        .collect();

    let username = whoami_name.clone().unwrap_or_else(|| "huggingface_user".to_string());

    let identity = AccessSummary {
        id: username.clone(),
        access_type: whoami_type.clone().unwrap_or_else(|| "user".into()).to_lowercase(),
        project: None,
        tenant: None,
        account_id: None,
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();

    // Extract token role/type from auth info.
    let auth = whoami.get("auth");
    let access_token = auth.and_then(|a| a.get("accessToken"));
    let token_role = access_token.and_then(|t| super::json_string(t, "role"));
    let token_type = auth.and_then(|a| super::json_string(a, "type"));
    let token_name = access_token.and_then(|t| super::json_string(t, "displayName"));
    let token_created = access_token.and_then(|t| super::json_string(t, "createdAt"));

    if let Some(ref role) = token_role {
        roles.push(RoleBinding {
            name: "token_role".into(),
            source: "huggingface".into(),
            permissions: vec![format!("role:{role}")],
        });

        match role.as_str() {
            "write" => permissions.risky.push("token:write".to_string()),
            "read" => permissions.read_only.push("token:read".to_string()),
            "admin" => permissions.admin.push("token:admin".to_string()),
            "fineGrained" | "fine-grained" => {}
            _ => permissions.read_only.push(format!("token:{role}")),
        }
    }

    // Enumerate organizations.
    for org in &whoami_orgs {
        let org_name = org.name.clone().unwrap_or_else(|| "unknown_org".to_string());
        let org_role = org.role_in_org.clone().unwrap_or_else(|| "member".to_string());

        roles.push(RoleBinding {
            name: format!("organization:{org_name}:{org_role}"),
            source: "huggingface".into(),
            permissions: vec![format!("organization:{org_role}")],
        });

        let token_can_write = matches!(token_role.as_deref(), Some("write" | "admin"));
        let token_is_fine_grained =
            matches!(token_role.as_deref(), Some("fineGrained" | "fine-grained"));
        let risk = match (org_role.as_str(), token_can_write, token_is_fine_grained) {
            ("admin", true, _) => {
                permissions.admin.push(format!("organization:{org_name}:admin"));
                Severity::High
            }
            ("write" | "contributor", true, _) => {
                permissions.risky.push(format!("organization:{org_name}:{org_role}"));
                Severity::Medium
            }
            ("admin" | "write" | "contributor", false, true) => {
                permissions.risky.push(format!("organization:{org_name}:scoped"));
                Severity::Medium
            }
            ("admin" | "write" | "contributor" | "read", false, false) => {
                permissions.read_only.push(format!("organization:{org_name}:read"));
                Severity::Low
            }
            ("no_access", _, _) => Severity::Low,
            _ => Severity::Low,
        };

        resources.push(ResourceExposure {
            resource_type: "organization".into(),
            name: org_name,
            permissions: vec![format!("org_role:{org_role}")],
            risk: severity_to_str(risk).to_string(),
            reason: "Organization membership available to the token".into(),
        });
    }

    // The unified user and organization repository inventory endpoints are specified by the
    // vendor OpenAPI schema above. Unlike author-filtered public searches, these settings APIs
    // return the authenticated token's actual visible models, datasets, Spaces, and buckets.
    let mut discovered_resources = Vec::new();
    match list_storage_resources(&client, token, None).await {
        Ok(mut user_resources) => discovered_resources.append(&mut user_resources),
        Err(err) => risk_notes.push(format!("User repository inventory failed: {err}")),
    }
    for org in &whoami_orgs {
        if let Some(org_name) = org.name.as_deref().filter(|name| !name.is_empty()) {
            match list_storage_resources(&client, token, Some(org_name)).await {
                Ok(mut org_resources) => discovered_resources.append(&mut org_resources),
                Err(err) => risk_notes.push(format!(
                    "Organization repository inventory failed for {org_name}: {err}"
                )),
            }
        }
    }

    let mut seen_resources = BTreeSet::new();
    for resource in &discovered_resources {
        if !seen_resources.insert((resource.resource_type.clone(), resource.id.clone())) {
            continue;
        }

        let visibility = resource.visibility.to_ascii_lowercase();
        let sensitive = matches!(visibility.as_str(), "private" | "protected");
        let risk = if sensitive { Severity::Medium } else { Severity::Low };
        let perm_label = format!("{}:{visibility}", resource.resource_type);
        let storage_suffix =
            resource.storage.map(|bytes| format!(" ({bytes} bytes stored)")).unwrap_or_default();

        resources.push(ResourceExposure {
            resource_type: resource.resource_type.clone(),
            name: resource.id.clone(),
            permissions: vec![perm_label.clone()],
            risk: severity_to_str(risk).to_string(),
            reason: format!(
                "Accessible {visibility} Hugging Face {}{storage_suffix}",
                resource.resource_type
            ),
        });

        if sensitive {
            permissions.risky.push(perm_label);
        } else {
            permissions.read_only.push(perm_label);
        }
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&token_role, &discovered_resources, &whoami_orgs);

    if discovered_resources.is_empty() && whoami_orgs.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Hugging Face account associated with the token".into(),
        });
        risk_notes.push(
            "Token did not enumerate any models, datasets, Spaces, buckets, or organizations"
                .into(),
        );
    }

    if token_role.is_none() {
        risk_notes.push("Hugging Face did not report token role information".into());
    }
    if matches!(token_role.as_deref(), Some("fineGrained" | "fine-grained")) {
        risk_notes.push(
            "Fine-grained token scope details are not exposed by whoami; resources reflect what the token could enumerate"
                .into(),
        );
    }
    Ok(AccessMapResult {
        cloud: "huggingface".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: token_name.or(whoami_full_name),
            username: whoami_name,
            account_type: whoami_type,
            company: None,
            location: None,
            email: whoami_email,
            url: Some(format!("https://huggingface.co/{username}")),
            token_type,
            created_at: token_created,
            last_used_at: None,
            expires_at: None,
            user_id: Some(username),
            scopes: token_role.into_iter().collect(),
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

const MAX_HF_PAGES: usize = 100;
const MAX_HF_RESOURCES: usize = 10_000;

fn is_same_origin(base: &Url, candidate: &Url) -> bool {
    base.scheme() == candidate.scheme()
        && base.host_str() == candidate.host_str()
        && base.port_or_known_default() == candidate.port_or_known_default()
}

async fn list_storage_resources(
    client: &Client,
    token: &str,
    organization: Option<&str>,
) -> Result<Vec<HfResource>> {
    // Vendor OpenAPI operations:
    // GET /api/settings/repositories
    // GET /api/organizations/{name}/settings/repositories
    // https://huggingface.co/.well-known/openapi.json
    let base_url = match organization {
        Some(org) => {
            Url::parse(&format!("{HUGGINGFACE_API}/organizations/{org}/settings/repositories"))?
        }
        None => Url::parse(&format!("{HUGGINGFACE_API}/settings/repositories"))?,
    };
    let mut url = base_url.clone();
    let mut seen_urls = std::collections::HashSet::new();
    seen_urls.insert(url.as_str().to_string());
    let mut resources = Vec::new();

    for _page in 0..MAX_HF_PAGES {
        let req = client.get(url.clone()).header(header::AUTHORIZATION, format!("Bearer {token}"));
        let (status, headers, body) =
            super::send_for_bytes(req, "Hugging Face access-map: failed to list unified resources")
                .await?;
        let next = headers
            .get(header::LINK)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_next_link);
        if !status.is_success() {
            return Err(anyhow!(
                "Hugging Face access-map: unified resource enumeration failed with HTTP {status}"
            ));
        }

        let val = super::parse_json_value(
            &body,
            "Hugging Face access-map: invalid unified resource JSON",
        )?;
        let arr = val
            .as_array()
            .ok_or_else(|| anyhow!("Hugging Face access-map: invalid unified resource JSON"))?;
        for item in arr {
            if resources.len() >= MAX_HF_RESOURCES {
                return Ok(resources);
            }
            resources.push(parse_hf_resource(item)?);
        }

        match next {
            Some(next) => {
                if !is_same_origin(&base_url, &next) {
                    tracing::warn!(
                        "Hugging Face access-map: ignoring cross-origin Link pagination URL"
                    );
                    break;
                }
                if !seen_urls.insert(next.as_str().to_string()) {
                    break;
                }
                url = next;
            }
            None => break,
        }
    }

    Ok(resources)
}

fn parse_next_link(value: &str) -> Option<Url> {
    value.split(',').find_map(|part| {
        let part = part.trim();
        let (url_part, params) = part.split_once('>')?;
        if params.contains("rel=\"next\"") {
            Url::parse(url_part.trim_start_matches('<').trim()).ok()
        } else {
            None
        }
    })
}

fn derive_severity(
    token_role: &Option<String>,
    resources: &[HfResource],
    organizations: &[HfOrg],
) -> Severity {
    let has_private_assets = resources.iter().any(|resource| {
        matches!(resource.visibility.to_ascii_lowercase().as_str(), "private" | "protected")
    });
    let has_admin_org = organizations.iter().any(|org| org.role_in_org.as_deref() == Some("admin"));

    if let Some(role) = token_role {
        match role.as_str() {
            "admin" => return Severity::High,
            "write" => {
                if has_private_assets || has_admin_org {
                    return Severity::High;
                }
                return Severity::Medium;
            }
            "fineGrained" | "fine-grained" => {
                if has_private_assets {
                    return Severity::Medium;
                }
                return Severity::Low;
            }
            _ => {}
        }
    }

    if has_private_assets { Severity::Medium } else { Severity::Low }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fine_grained_token_is_not_implicitly_admin() {
        let role = Some("fineGrained".to_string());
        let public = vec![HfResource {
            id: "owner/model".into(),
            resource_type: "model".into(),
            visibility: "public".into(),
            storage: None,
        }];
        assert!(matches!(derive_severity(&role, &public, &[]), Severity::Low));
    }

    #[test]
    fn pagination_link_origin_guard_rejects_cross_origin_targets() {
        let base = Url::parse("https://huggingface.co/api/models").unwrap();
        let same = Url::parse("https://huggingface.co/api/models?cursor=abc").unwrap();
        let evil_host = Url::parse("https://evil.example/api/models?cursor=abc").unwrap();
        let evil_scheme = Url::parse("http://huggingface.co/api/models?cursor=abc").unwrap();
        let evil_port = Url::parse("https://huggingface.co:8443/api/models?cursor=abc").unwrap();

        assert!(is_same_origin(&base, &same));
        assert!(!is_same_origin(&base, &evil_host));
        assert!(!is_same_origin(&base, &evil_scheme));
        assert!(!is_same_origin(&base, &evil_port));
    }

    #[test]
    fn protected_resources_raise_severity() {
        let role = Some("read".to_string());
        let protected = vec![HfResource {
            id: "owner/space".into(),
            resource_type: "space".into(),
            visibility: "protected".into(),
            storage: None,
        }];
        assert!(matches!(derive_severity(&role, &protected, &[]), Severity::Medium));
    }

    #[test]
    fn private_bucket_raises_severity() {
        let role = Some("read".to_string());
        let private_bucket = vec![HfResource {
            id: "owner/checkpoints".into(),
            resource_type: "bucket".into(),
            visibility: "private".into(),
            storage: Some(42),
        }];
        assert!(matches!(derive_severity(&role, &private_bucket, &[]), Severity::Medium));
    }

    #[test]
    fn bucket_inventory_metadata_deserializes() {
        let resource = parse_hf_resource(&serde_json::json!({
            "id": "owner/checkpoints",
            "type": "bucket",
            "visibility": "private",
            "storage": 42,
            "updatedAt": "2026-08-27T00:00:00Z",
            "storagePercent": 0.1
        }))
        .unwrap();

        assert_eq!(resource.id, "owner/checkpoints");
        assert_eq!(resource.resource_type, "bucket");
        assert_eq!(resource.visibility, "private");
        assert_eq!(resource.storage, Some(42));
    }

    #[test]
    fn write_token_with_admin_org_is_high_severity() {
        let role = Some("write".to_string());
        let organizations =
            vec![HfOrg { name: Some("example".into()), role_in_org: Some("admin".into()) }];
        assert!(matches!(derive_severity(&role, &[], &organizations), Severity::High));
    }
}
