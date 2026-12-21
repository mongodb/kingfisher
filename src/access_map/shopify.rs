use anyhow::{Result, anyhow};
use reqwest::{Client, header};
use serde_json::Value;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const SHOPIFY_API_VERSION: &str = "2024-10";

struct ShopInfo {
    id: Option<u64>,
    name: Option<String>,
    email: Option<String>,
    domain: Option<String>,
}

/// Entry point when invoked via the CLI `access-map shopify` subcommand.
pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "Shopify credential file",
        "Shopify access-map requires a credential file with token and subdomain",
    )?;
    let (token, subdomain) = parse_shopify_credentials(&raw)?;
    map_access_from_token_and_subdomain(&token, &subdomain).await
}

fn validate_shopify_subdomain(raw: &str) -> Result<String> {
    let subdomain = raw.trim().to_ascii_lowercase();
    if subdomain.is_empty()
        || subdomain.len() > 63
        || subdomain.starts_with('-')
        || subdomain.ends_with('-')
        || !subdomain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(anyhow!(
            "Invalid Shopify store subdomain: must be a single DNS label (1-63 ASCII alphanumerics or hyphens)"
        ));
    }
    Ok(subdomain)
}

/// Maps a Shopify access token and store subdomain to an access profile.
pub async fn map_access_from_token_and_subdomain(
    token: &str,
    subdomain: &str,
) -> Result<AccessMapResult> {
    let subdomain = validate_shopify_subdomain(subdomain)?;
    let base_url = format!("https://{subdomain}.myshopify.com");
    map_access_from_token_and_subdomain_at(token, &subdomain, &base_url).await
}

async fn map_access_from_token_and_subdomain_at(
    token: &str,
    subdomain: &str,
    base_url: &str,
) -> Result<AccessMapResult> {
    let subdomain = subdomain.to_string();
    let base_url = base_url.trim_end_matches('/').to_string();
    let client = super::build_http_client("Shopify", None)?;

    let mut risk_notes = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut detected_scopes: Vec<String> = Vec::new();

    // Fetch shop info
    let shop = fetch_shop(&client, token, &base_url).await?;

    let shop_id = shop.id.map(|id| id.to_string()).unwrap_or_default();
    let shop_name = shop.name.clone().unwrap_or_default();
    let shop_email = shop.email.clone();
    let shop_domain = shop.domain.clone();

    // Probe endpoints to detect scopes
    let probes =
        [("orders", "read_orders"), ("customers", "read_customers"), ("products", "read_products")];

    for (resource, scope) in &probes {
        match probe_endpoint(&client, token, &base_url, resource).await {
            Ok(true) => {
                detected_scopes.push(scope.to_string());
            }
            Ok(false) => {}
            Err(err) => {
                warn!("Shopify access-map: probe for {resource} failed: {err}");
            }
        }
    }

    // Classify scopes
    let admin_scopes = ["write_customers", "write_orders", "write_products", "write_script_tags"];
    let risky_scopes = ["read_customers", "read_orders", "write_products"];
    let read_scopes = ["read_products", "read_inventory"];

    for scope in &detected_scopes {
        if admin_scopes.contains(&scope.as_str()) {
            permissions.admin.push(scope.clone());
        } else if risky_scopes.contains(&scope.as_str()) {
            permissions.risky.push(scope.clone());
        } else if read_scopes.contains(&scope.as_str()) {
            permissions.read_only.push(scope.clone());
        }
    }

    permissions.sort_and_dedup();

    // Determine severity
    let has_customer_order_write =
        detected_scopes.iter().any(|s| s == "write_customers" || s == "write_orders");
    let has_customer_order_read =
        detected_scopes.iter().any(|s| s == "read_customers" || s == "read_orders");

    let severity = if has_customer_order_write {
        Severity::Critical
    } else if has_customer_order_read {
        Severity::High
    } else {
        Severity::Medium
    };

    if has_customer_order_write {
        risk_notes.push("Token has write access to customer or order data".to_string());
    }
    if has_customer_order_read {
        risk_notes.push("Token can read customer PII or financial order data".to_string());
    }

    let roles = vec![RoleBinding {
        name: "shopify_access_token".into(),
        source: "shopify".into(),
        permissions: detected_scopes.clone(),
    }];

    let mut resources = vec![ResourceExposure {
        resource_type: "shopify_store".into(),
        name: shop_name.clone(),
        permissions: detected_scopes.clone(),
        risk: severity_to_str(severity).to_string(),
        reason: "Shopify store accessible with this token".to_string(),
    }];

    if detected_scopes.iter().any(|s| s == "read_customers") {
        resources.push(ResourceExposure {
            resource_type: "customer_data".into(),
            name: format!("{subdomain} customers"),
            permissions: vec!["read_customers".into()],
            risk: severity_to_str(Severity::High).to_string(),
            reason: "Customer PII is accessible".to_string(),
        });
    }
    if detected_scopes.iter().any(|s| s == "read_orders") {
        resources.push(ResourceExposure {
            resource_type: "order_data".into(),
            name: format!("{subdomain} orders"),
            permissions: vec!["read_orders".into()],
            risk: severity_to_str(Severity::High).to_string(),
            reason: "Financial order data is accessible".to_string(),
        });
    }

    Ok(AccessMapResult {
        cloud: "shopify".into(),
        identity: AccessSummary {
            id: shop_email.clone().unwrap_or_else(|| shop_name.clone()),
            access_type: "token".into(),
            project: Some(subdomain.clone()),
            tenant: shop_domain,
            account_id: Some(shop_id.clone()),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: Some(shop_name),
            username: None,
            account_type: Some("shopify_access_token".into()),
            company: None,
            location: None,
            email: shop_email,
            url: Some(base_url),
            token_type: Some("access_token".into()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: Some(shop_id),
            scopes: detected_scopes,
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

fn parse_shopify_credentials(raw: &str) -> Result<(String, String)> {
    if let Ok(json) = serde_json::from_slice::<Value>(raw.as_bytes()) {
        let token = json
            .get("token")
            .or_else(|| json.get("access_token"))
            .or_else(|| json.get("shopify_token"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string());
        let subdomain = json
            .get("subdomain")
            .or_else(|| json.get("store"))
            .or_else(|| json.get("shop"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string());

        if let (Some(token), Some(subdomain)) = (token, subdomain) {
            return Ok((token, subdomain));
        }
    }

    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if lines.len() >= 2 {
        return Ok((lines[0].to_string(), lines[1].to_string()));
    }

    Err(anyhow!(
        "Shopify credential format not recognized. Provide JSON with token + subdomain, or two lines (token, subdomain)."
    ))
}

async fn fetch_shop(client: &Client, token: &str, base_url: &str) -> Result<ShopInfo> {
    let v = super::send_for_json(
        client
            .get(format!("{base_url}/admin/api/{SHOPIFY_API_VERSION}/shop.json"))
            .header("X-Shopify-Access-Token", token)
            .header(header::ACCEPT, "application/json"),
        "Shopify access-map: failed to query shop endpoint",
        "Shopify access-map: shop endpoint returned",
        "Shopify access-map: invalid shop JSON",
    )
    .await?;
    let shop = v.get("shop").ok_or_else(|| anyhow!("Shopify access-map: invalid shop JSON"))?;
    Ok(ShopInfo {
        id: super::json_u64(shop, "id"),
        name: super::json_string(shop, "name"),
        email: super::json_string(shop, "email"),
        domain: super::json_string(shop, "domain"),
    })
}

async fn probe_endpoint(
    client: &Client,
    token: &str,
    base_url: &str,
    resource: &str,
) -> Result<bool> {
    let req = client
        .get(format!("{base_url}/admin/api/{SHOPIFY_API_VERSION}/{resource}.json?limit=1"))
        .header("X-Shopify-Access-Token", token)
        .header(header::ACCEPT, "application/json");
    let (status, _, _) =
        super::send_for_bytes(req, "Shopify access-map: probe request failed").await?;
    Ok(status.is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{any, header, method, path},
    };

    #[tokio::test]
    async fn access_token_header_is_never_forwarded_to_cross_origin_redirect() {
        let origin = MockServer::start().await;
        let destination = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(format!("/admin/api/{SHOPIFY_API_VERSION}/shop.json")))
            .and(header("X-Shopify-Access-Token", "shpat_secret_token"))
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

        assert!(
            map_access_from_token_and_subdomain_at("shpat_secret_token", "demo", &origin.uri())
                .await
                .is_err()
        );
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn validate_shopify_subdomain_rejects_url_authority_injection() {
        assert_eq!(validate_shopify_subdomain("My-Store-1").unwrap(), "my-store-1");
        for bad in ["", "evil.com#", "a@b", "a/b", "-leading", "trailing-", "a.b", "store:8080"] {
            assert!(validate_shopify_subdomain(bad).is_err(), "should reject {bad:?}");
        }
    }
}
