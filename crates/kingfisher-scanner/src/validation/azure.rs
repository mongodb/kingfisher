use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as b64};
use http::StatusCode;
use jiff::Timestamp;
use kingfisher_core::hex;
use kingfisher_core::xml::{XmlEvent, XmlReader};
use serde_json::Value as JsonValue;

use super::crypto_hash::{hmac_sha256, sha1};
use super::http_client::{self, Client, HeaderMap, HeaderValue};

use super::{
    Cache, CachedResponse, GLOBAL_USER_AGENT, SsrfSafeResolver, VALIDATION_CACHE_SECONDS,
    ValidationResponseBody, limits::ResourceTimeout, validation_body,
};

const AZURE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const AZURE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

static AZURE_CLIENT: OnceLock<Client> = OnceLock::new();
static AZURE_NO_TIMEOUT_CLIENT: OnceLock<Client> = OnceLock::new();

fn azure_http_client() -> Result<&'static Client> {
    if super::limits::NetworkLimits::current().no_timeouts {
        if let Some(client) = AZURE_NO_TIMEOUT_CLIENT.get() {
            return Ok(client);
        }
        let client = Client::builder()
            .redirect(http_client::redirect::Policy::none())
            .user_agent(GLOBAL_USER_AGENT.as_str())
            .dns_resolver(Arc::new(SsrfSafeResolver::new(false)))
            .build()?;
        return Ok(AZURE_NO_TIMEOUT_CLIENT.get_or_init(|| client));
    }
    if let Some(client) = AZURE_CLIENT.get() {
        return Ok(client);
    }
    let client = Client::builder()
        .redirect(http_client::redirect::Policy::none())
        .user_agent(GLOBAL_USER_AGENT.as_str())
        .connect_timeout(AZURE_CONNECT_TIMEOUT)
        .dns_resolver(Arc::new(SsrfSafeResolver::new(false)))
        .build()?;
    Ok(AZURE_CLIENT.get_or_init(|| client))
}

pub fn generate_azure_cache_key(azure_json: &str) -> String {
    format!("AZURE:{}", hex::encode(sha1(azure_json.as_bytes())))
}

pub(super) fn is_storage_account_name(name: &str) -> bool {
    (3..=24).contains(&name.len())
        && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

/// Validate Azure Storage credentials synchronously without Azure SDK crates.
pub fn validate_azure_storage_credentials_sync(
    azure_json: &str,
    cache: &Cache,
) -> Result<(bool, ValidationResponseBody)> {
    let cache_key = generate_azure_cache_key(azure_json);

    if let Some(e) = cache.get(&cache_key) {
        let c = e.value();
        if c.timestamp.elapsed() < Duration::from_secs(VALIDATION_CACHE_SECONDS) {
            return Ok((c.is_valid, c.body.clone()));
        }
    }

    let tok: JsonValue = serde_json::from_slice(azure_json.as_bytes())?;
    let storage_account = tok["storage_account"].as_str().unwrap_or("");
    let storage_key = tok["storage_key"].as_str().unwrap_or("");
    if storage_account.is_empty() || storage_key.is_empty() {
        let msg =
            validation_body::from_string("Missing storage_account or storage_key".to_string());
        cache.insert(cache_key, CachedResponse::new(msg.clone(), StatusCode::BAD_REQUEST, false));
        return Ok((false, msg));
    }
    ensure!(is_storage_account_name(storage_account), "Invalid Azure storage account name");

    let now_rfc = kingfisher_core::time_fmt::format_http_gmt(Timestamp::now().as_second());
    let url =
        format!("https://{account}.blob.core.windows.net/?comp=list", account = storage_account);

    let canon_headers = format!("x-ms-date:{now_rfc}\nx-ms-version:2023-11-03\n");
    let canon_resource = format!("/{account}/\ncomp:list", account = storage_account);
    let string_to_sign = format!(
        "GET\n\n\n\n\n\n\n\n\n\n\n\n{headers}{resource}",
        headers = canon_headers,
        resource = canon_resource
    );

    let key_bytes = b64.decode(storage_key)?;
    let signature = b64.encode(hmac_sha256(&key_bytes, string_to_sign.as_bytes()));

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-ms-date", HeaderValue::from_str(&now_rfc)?);
    hdrs.insert("x-ms-version", HeaderValue::from_static("2023-11-03"));
    hdrs.insert(
        "Authorization",
        HeaderValue::from_str(&format!(
            "SharedKey {account}:{sig}",
            account = storage_account,
            sig = signature
        ))?,
    );

    let client = azure_http_client()?;
    let resp = client.get(&url).headers(hdrs).resource_timeout(AZURE_REQUEST_TIMEOUT).send()?;

    let status = resp.status();
    let body_txt = resp.text()?;

    if !status.is_success() {
        let body = format!("Azure Storage validation failed (HTTP {}): {body_txt}", status);
        let body_opt = validation_body::from_string(body.clone());
        cache.insert(cache_key, CachedResponse::new(body_opt, status, false));
        return Err(anyhow!(body));
    }

    let mut reader = XmlReader::new(&body_txt).trim_text(true);
    let mut names = Vec::new();

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Eof) => break,
            Ok(XmlEvent::Start(e)) if e.name().eq_ignore_ascii_case("name") => {
                names
                    .push(reader.read_text(e.name()).map_err(|e| anyhow!("XML parse error: {e}"))?);
            }
            Err(e) => return Err(anyhow!("XML parse error: {e}")),
            _ => {}
        }
    }

    let body = format!("Account: {}; Containers: {:?}", storage_account, names);
    let body_opt = validation_body::from_string(body);
    cache.insert(cache_key, CachedResponse::new(body_opt.clone(), StatusCode::OK, true));
    Ok((true, body_opt))
}

/// Validate Azure Storage credentials without Azure SDK crates.
pub async fn validate_azure_storage_credentials(
    azure_json: &str,
    cache: &Cache,
) -> Result<(bool, ValidationResponseBody)> {
    let azure_json = azure_json.to_owned();
    let cache = Arc::clone(cache);
    http_client::spawn_blocking_future(move || {
        validate_azure_storage_credentials_sync(&azure_json, &cache)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_storage_accounts_that_could_change_the_request_destination() {
        assert!(is_storage_account_name("storageaccount1"));
        for account in ["ab", "a.b", "127.0.0.1/", "a@b", "a/b", "storage_account"] {
            let credentials =
                serde_json::json!({"storage_account": account, "storage_key": "YQ=="});
            let error = validate_azure_storage_credentials_sync(
                &credentials.to_string(),
                &Cache::default(),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "Invalid Azure storage account name");
        }
    }
}
