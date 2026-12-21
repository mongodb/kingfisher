use std::{collections::HashSet, path::Path};

use crate::{
    object_cache::{ObjectScanOptions, ObjectVersion},
    path_selection::PathSelection,
};
use anyhow::{Context, Result};
use futures::TryStreamExt;
use tracing::{debug, warn};

mod client;
use client::{
    Client, ClientConfig, Error as StorageError, GetObjectRequest, ListObjectsRequest,
    ListObjectsResponse, Object,
};
pub use client::{CredentialsFile, TokenProvider};

fn object_version(object: &Object) -> ObjectVersion {
    ObjectVersion {
        identity: if object.generation > 0 {
            Some(object.generation.to_string())
        } else {
            (!object.etag.is_empty()).then(|| object.etag.clone())
        },
        modified: object.updated.map(|time| time.to_string()),
        size: u64::try_from(object.size).ok(),
    }
}

fn version_disappeared(error: &StorageError) -> bool {
    matches!(error.status().map(|status| status.as_u16()), Some(404 | 412))
}

async fn download_current_object(
    client: &Client,
    bucket: &str,
    mut object: Object,
    max_object_bytes: Option<u64>,
) -> Result<Option<(ObjectVersion, Vec<u8>)>> {
    for attempt in 0..=1 {
        if max_object_bytes
            .is_some_and(|limit| object_version(&object).size.is_some_and(|size| size > limit))
        {
            return Ok(None);
        }
        let request = GetObjectRequest {
            bucket: bucket.to_owned(),
            object: object.name.clone(),
            generation: (object.generation > 0).then_some(object.generation),
        };
        match client.download_streamed_object(&request).await {
            Ok(stream) => {
                futures::pin_mut!(stream);
                let mut data = Vec::new();
                while let Some(chunk) =
                    stream.try_next().await.context("Failed to read GCS object body")?
                {
                    if max_object_bytes
                        .is_some_and(|limit| data.len() as u64 + chunk.len() as u64 > limit)
                    {
                        return Ok(None);
                    }
                    data.extend_from_slice(&chunk);
                }
                return Ok(Some((object_version(&object), data)));
            }
            Err(error) if version_disappeared(&error) => {
                if attempt == 1 {
                    warn!(object = %object.name, "GCS object changed again while downloading; skipping it until the next scan");
                    return Ok(None);
                }
                debug!(object = %object.name, "Listed GCS generation disappeared; refreshing object metadata");
                match client.get_object(&GetObjectRequest { generation: None, ..request }).await {
                    Ok(current) => object = current,
                    Err(error) if version_disappeared(&error) => {
                        warn!(object = %object.name, "GCS object disappeared after listing; skipping it until the next scan");
                        return Ok(None);
                    }
                    Err(error) => {
                        return Err(error).context("Cannot refresh changed GCS object metadata");
                    }
                }
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to fetch object {}", object.name));
            }
        }
    }
    unreachable!()
}

/// Visit every object in the given GCS bucket, optionally filtered by prefix.
///
/// Authentication is attempted via Application Default Credentials. When that
/// fails and no explicit service account path was provided, the client falls
/// back to anonymous access so public buckets can still be scanned.
pub async fn visit_bucket_objects<F>(
    bucket: &str,
    prefix: Option<&str>,
    service_account_path: Option<&Path>,
    visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_bucket_objects_selected(
        bucket,
        prefix,
        service_account_path,
        &PathSelection::default(),
        None,
        None,
        visitor,
    )
    .await
}

pub async fn visit_bucket_objects_selected<F>(
    bucket: &str,
    prefix: Option<&str>,
    service_account_path: Option<&Path>,
    selection: &PathSelection,
    cache_dir: Option<&Path>,
    max_object_bytes: Option<u64>,
    visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_bucket_objects_with_options(
        bucket,
        prefix,
        service_account_path,
        selection,
        ObjectScanOptions { cache_dir, max_object_bytes, ..Default::default() },
        visitor,
    )
    .await
}

pub(crate) async fn visit_bucket_objects_with_options<F>(
    bucket: &str,
    prefix: Option<&str>,
    service_account_path: Option<&Path>,
    selection: &PathSelection,
    options: ObjectScanOptions<'_>,
    visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    selection.check()?;
    let Some(selection) = selection.within_prefix(prefix) else { return Ok(()) };
    let config_result = if let Some(path) = service_account_path {
        let credentials = CredentialsFile::new_from_file(path.to_string_lossy().into_owned())
            .await
            .with_context(|| {
                format!("Failed to read GCS service account credentials from {}", path.display())
            })?;

        ClientConfig::default().with_credentials(credentials).await
    } else {
        ClientConfig::default().with_auth().await
    };

    let config = match config_result {
        Ok(config) => config,
        Err(err) => {
            if service_account_path.is_some()
                || std::env::var("GOOGLE_APPLICATION_CREDENTIALS").is_ok()
                || std::env::var("GOOGLE_APPLICATION_CREDENTIALS_JSON").is_ok()
            {
                return Err(err)
                    .context("Failed to authenticate with GCS using provided credentials");
            }
            debug!("Falling back to anonymous GCS access: {err}");
            ClientConfig::default().anonymous()
        }
    };

    visit_with_client_options(&Client::new(config), bucket, &selection, options, visitor).await
}

#[cfg(test)]
async fn visit_with_client<F>(
    client: &Client,
    bucket: &str,
    selection: &PathSelection,
    cache_dir: Option<&Path>,
    max_object_bytes: Option<u64>,
    visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_with_client_options(
        client,
        bucket,
        selection,
        ObjectScanOptions { cache_dir, max_object_bytes, ..Default::default() },
        visitor,
    )
    .await
}

async fn visit_with_client_options<F>(
    client: &Client,
    bucket: &str,
    selection: &PathSelection,
    options: ObjectScanOptions<'_>,
    mut visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    let max_object_bytes = options.max_object_bytes;
    let excludes = crate::build_exclude_globset(options.exclusions)?;
    let mut cache =
        options.open_cache(&client.cache_source(bucket), &client.cache_auth_scope(), selection)?;
    // Defer replaying previously checkpointed objects until the current credentials
    // have successfully listed the bucket.
    let mut pending_replay =
        cache.as_ref().map(|cache| cache.completed_objects()).unwrap_or_default();
    let prefixes = selection.listing_prefixes(None);
    for prefix in &prefixes {
        if cache.as_ref().is_some_and(|cache| cache.scope_complete(prefix)) {
            continue;
        }
        let mut page_token = cache.as_ref().and_then(|cache| cache.continuation_token(prefix));
        let mut tokens = HashSet::new();
        if let Some(token) = &page_token {
            tokens.insert(token.clone());
        }

        loop {
            let request = ListObjectsRequest {
                bucket: bucket.to_string(),
                prefix: (!prefix.is_empty()).then(|| prefix.clone()),
                page_token: page_token.clone(),
            };

            let mut response: ListObjectsResponse = client
                .list_objects(&request)
                .await
                .with_context(|| format!("Failed to list objects in bucket {bucket}"))?;

            if !pending_replay.is_empty()
                && let Some(cache) = &cache
            {
                for key in std::mem::take(&mut pending_replay) {
                    visitor(key.clone(), cache.read(&key)?)?;
                }
            }

            if let Some(items) = response.items.take() {
                for object in items.into_iter().filter(|o| !o.name.is_empty()) {
                    if !selection.matches(&object.name)
                        || excludes.as_ref().is_some_and(|set| set.is_match(&object.name))
                        || (object.name.ends_with('/') && object.size == 0)
                        || max_object_bytes.is_some_and(|limit| {
                            object_version(&object).size.is_some_and(|size| size > limit)
                        })
                    {
                        continue;
                    }
                    let mut version = object_version(&object);
                    let cached = cache
                        .as_ref()
                        .map(|cache| cache.cached(&object.name, &version))
                        .transpose()?
                        .flatten();
                    let data = if let Some(data) = cached {
                        data
                    } else {
                        let Some((current_version, data)) = download_current_object(
                            client,
                            bucket,
                            object.clone(),
                            max_object_bytes,
                        )
                        .await?
                        else {
                            continue;
                        };
                        version = current_version;
                        data
                    };

                    if let Some(cache) = &mut cache {
                        cache.store(&object.name, version, &data)?;
                    }

                    visitor(object.name, data)?;
                }
            }

            match response.next_page_token {
                Some(token) if !token.is_empty() => {
                    anyhow::ensure!(
                        tokens.insert(token.clone()),
                        "GCS listing repeated a page token"
                    );
                    page_token = Some(token);
                    if let Some(cache) = &mut cache {
                        cache.finish_page(prefix, page_token.clone())?;
                    }
                }
                _ => {
                    if let Some(cache) = &mut cache {
                        cache.finish_page(prefix, None)?;
                    }
                    break;
                }
            }
        }
    }
    if !pending_replay.is_empty()
        && let Some(cache) = &cache
    {
        let probe_prefix = prefixes.first().filter(|p| !p.is_empty()).cloned();
        let request = ListObjectsRequest {
            bucket: bucket.to_string(),
            prefix: probe_prefix,
            page_token: None,
        };
        client
            .list_objects(&request)
            .await
            .with_context(|| format!("Failed to verify access to bucket {bucket}"))?;
        for key in std::mem::take(&mut pending_replay) {
            visitor(key.clone(), cache.read(&key)?)?;
        }
    }
    if let Some(cache) = &mut cache {
        cache.finish()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param, query_param_is_missing},
    };

    fn client(server: &MockServer) -> Client {
        Client::new(ClientConfig {
            storage_endpoint: server.uri(),
            ..ClientConfig::default().anonymous()
        })
    }

    fn object(key: &str, generation: i64) -> serde_json::Value {
        json!({"selfLink":"", "mediaLink":"", "name":key, "id":key, "bucket":"bucket", "metageneration":"1", "generation":generation.to_string(), "size":"6"})
    }

    #[test]
    fn debug_omits_nested_credentials() {
        let creds = CredentialsFile::new_from_str(
            r#"{"type":"impersonated_service_account","source_credentials":{"type":"authorized_user","refresh_token":"synthetic-secret"}}"#,
        )
        .unwrap();
        assert!(!format!("{creds:?}").contains("synthetic-secret"));
    }

    #[test]
    fn metadata_preserves_cache_generation_etag_time_and_size_semantics() {
        let mut metadata = object("secret.env", i64::MAX);
        metadata["etag"] = json!("fixture-etag");
        metadata["updated"] = json!("2024-01-01T00:00:00Z");
        let parsed: Object = serde_json::from_value(metadata.clone()).unwrap();
        assert_eq!(parsed.updated.unwrap().as_second(), 1_704_067_200);
        let version = object_version(&parsed);
        assert_eq!(version.identity.as_deref(), Some("9223372036854775807"));
        assert_eq!(version.size, Some(6));
        assert!(version.modified.is_some());

        metadata["generation"] = json!("0");
        metadata["size"] = json!("-1");
        let version = object_version(&serde_json::from_value(metadata.clone()).unwrap());
        assert_eq!(version.identity.as_deref(), Some("fixture-etag"));
        assert_eq!(version.size, None);

        metadata.as_object_mut().unwrap().remove("generation");
        assert!(serde_json::from_value::<Object>(metadata).is_err());
    }

    #[tokio::test]
    async fn anonymous_listing_round_trips_reserved_names_prefixes_and_page_tokens() {
        let server = MockServer::start().await;
        let prefix = "configs/ +%?#雪/";
        let key = format!("{prefix}secret.env");
        let token = "next +/?&=%雪";
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/bucket/o"))
            .and(query_param("prefix", prefix))
            .and(query_param_is_missing("pageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [object(&key, 23), object(&format!("{prefix}vendor/dependency.env"), 24)], "nextPageToken": token,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/bucket/o/configs%2F%20%2B%25%3F%23%E9%9B%AA%2Fsecret.env"))
            .and(query_param("alt", "media"))
            .and(query_param("generation", "23"))
            .respond_with(ResponseTemplate::new(200).set_body_string("secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/bucket/o"))
            .and(query_param("prefix", prefix))
            .and(query_param("pageToken", token))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let mut seen = Vec::new();
        visit_with_client_options(
            &client(&server),
            "bucket",
            &PathSelection { include_prefixes: vec![prefix.into()], ..Default::default() },
            ObjectScanOptions { exclusions: &["vendor/".into()], ..Default::default() },
            |name, data| {
                seen.push((name, data));
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(seen, [(key, b"secret".to_vec())]);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().all(|request| !request.headers.contains_key("authorization")));
    }

    #[tokio::test]
    async fn authenticated_requests_reuse_tokens_and_refresh_expired_credentials() {
        for expires_in in [0, 3600] {
            let server = MockServer::start().await;
            let response_number = std::sync::atomic::AtomicUsize::new(0);
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(move |_: &wiremock::Request| {
                    let first =
                        response_number.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                    ResponseTemplate::new(200).set_body_json(json!({
                        "access_token": if first { "initial-token" } else { "refreshed-token" },
                        "token_type": "Bearer",
                        "expires_in": if first { expires_in } else { 3600 },
                    }))
                })
                .expect(if expires_in == 0 { 2 } else { 1 })
                .mount(&server)
                .await;
            let authorization =
                if expires_in == 0 { "Bearer refreshed-token" } else { "Bearer initial-token" };
            Mock::given(method("GET"))
                .and(path("/storage/v1/b/bucket/o"))
                .and(wiremock::matchers::header("authorization", authorization))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"items": [object("secret.env", 1)]})),
                )
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/storage/v1/b/bucket/o/secret.env"))
                .and(query_param("alt", "media"))
                .and(wiremock::matchers::header("authorization", authorization))
                .respond_with(ResponseTemplate::new(200).set_body_string("secret"))
                .expect(1)
                .mount(&server)
                .await;
            let credentials = CredentialsFile::new_from_str(
                &json!({
                    "type": "authorized_user",
                    "client_id": "fixture-client",
                    "client_secret": "fixture-secret",
                    "refresh_token": "fixture-refresh-token",
                    "token_uri": format!("{}/token", server.uri()),
                })
                .to_string(),
            )
            .unwrap();
            let config = ClientConfig::default().with_credentials(credentials).await.unwrap();
            let client = Client::new(ClientConfig { storage_endpoint: server.uri(), ..config });
            let mut seen = Vec::new();
            visit_with_client(
                &client,
                "bucket",
                &PathSelection::default(),
                None,
                None,
                |key, data| {
                    seen.push((key, data));
                    Ok(())
                },
            )
            .await
            .unwrap();
            assert_eq!(seen, [("secret.env".into(), b"secret".to_vec())]);
        }
    }

    #[tokio::test]
    async fn token_refresh_failures_do_not_retry_storage_anonymously() {
        let server = MockServer::start().await;
        let response_number = std::sync::atomic::AtomicUsize::new(0);
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(move |_: &wiremock::Request| {
                if response_number.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "access_token": "expired", "token_type": "Bearer", "expires_in": 0,
                    }))
                } else {
                    ResponseTemplate::new(401).set_body_json(json!({"error": "invalid_grant"}))
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let credentials = CredentialsFile::new_from_str(
            &json!({
                "type": "authorized_user", "client_id": "fixture-client",
                "client_secret": "fixture-secret", "refresh_token": "fixture-refresh-token",
                "token_uri": format!("{}/token", server.uri()),
            })
            .to_string(),
        )
        .unwrap();
        let config = ClientConfig::default().with_credentials(credentials).await.unwrap();
        let client = Client::new(ClientConfig { storage_endpoint: server.uri(), ..config });
        let error =
            visit_with_client(&client, "bucket", &PathSelection::default(), None, None, |_, _| {
                panic!("an expired credential must not visit objects anonymously")
            })
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("GCS token source failed"));
    }

    #[tokio::test]
    async fn empty_listing_omits_optional_query_parameters() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/bucket/o"))
            .and(query_param_is_missing("prefix"))
            .and(query_param_is_missing("pageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            None,
            None,
            |_, _| panic!("an empty listing must not visit objects"),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn focused_listing_resumes_and_uses_generation_cache_without_losing_results() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let selection = PathSelection {
            include_prefixes: vec!["configs/".into(), "configs/nested/".into()],
            exclude_prefixes: vec!["configs/generated/".into()],
            include_extensions: vec!["env".into()],
            ..Default::default()
        };
        Mock::given(method("GET")).and(path("/storage/v1/b/bucket/o"))
            .and(query_param("prefix", "configs/")).and(query_param_is_missing("pageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items":[object("configs/first.env",1), object("configs/generated/key.env",1), object("configs/photo.png",1)], "nextPageToken":"next"})))
            .expect(1).mount(&server).await;
        Mock::given(query_param("alt", "media"))
            .and(query_param("generation", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_string("secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(query_param("pageToken", "next"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            visit_with_client(
                &client(&server),
                "bucket",
                &selection,
                Some(root.path()),
                None,
                |_, _| Ok(())
            )
            .await
            .is_err()
        );
        server.verify().await;
        server.reset().await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .and(query_param("prefix", "configs/"))
            .and(query_param("pageToken", "next"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items":[object("configs/second.env",1)]})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(query_param("alt", "media"))
            .respond_with(ResponseTemplate::new(200).set_body_string("secret"))
            .expect(1)
            .mount(&server)
            .await;
        let mut keys = Vec::new();
        visit_with_client(
            &client(&server),
            "bucket",
            &selection,
            Some(root.path()),
            None,
            |key, _| {
                keys.push(key);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(keys, ["configs/first.env", "configs/second.env"]);
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        server.verify().await;
        server.reset().await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .and(query_param("prefix", "configs/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"items":[object("configs/first.env",1), object("configs/second.env",2)]}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(query_param("alt", "media"))
            .and(query_param("generation", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_string("new secret"))
            .expect(1)
            .mount(&server)
            .await;
        let mut bodies = Vec::new();
        visit_with_client(
            &client(&server),
            "bucket",
            &selection,
            Some(root.path()),
            None,
            |_, bytes| {
                bodies.push(bytes);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(bodies, [b"secret".to_vec(), b"new secret".to_vec()]);
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn repeated_page_tokens_fail_instead_of_hanging() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items":[],"nextPageToken":"same"})),
            )
            .expect(2)
            .mount(&server)
            .await;
        let error = visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            None,
            None,
            |_, _| Ok(()),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("repeated"));
    }

    #[tokio::test]
    async fn replaced_and_deleted_generations_do_not_abort_other_objects() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        Mock::given(path("/storage/v1/b/bucket/o")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"items":[object("changing.env",1),object("deleted.env",1),object("stable.env",1)]}))).expect(1).mount(&server).await;
        Mock::given(path("/storage/v1/b/bucket/o/changing.env"))
            .and(query_param("alt", "media"))
            .and(query_param("generation", "1"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/storage/v1/b/bucket/o/changing.env"))
            .and(query_param_is_missing("alt"))
            .and(query_param_is_missing("generation"))
            .respond_with(ResponseTemplate::new(200).set_body_json(object("changing.env", 2)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/storage/v1/b/bucket/o/changing.env"))
            .and(query_param("alt", "media"))
            .and(query_param("generation", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_string("newest"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/storage/v1/b/bucket/o/deleted.env"))
            .respond_with(ResponseTemplate::new(404))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path("/storage/v1/b/bucket/o/stable.env"))
            .and(query_param("generation", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_string("stable"))
            .expect(1)
            .mount(&server)
            .await;
        let mut seen = Vec::new();
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            Some(root.path()),
            None,
            |key, data| {
                seen.push((key, data));
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            seen,
            [
                ("changing.env".into(), b"newest".to_vec()),
                ("stable.env".into(), b"stable".to_vec())
            ]
        );
        server.verify().await;
        server.reset().await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    json!({"items":[object("changing.env",2),object("stable.env",1)]}),
                ),
            )
            .expect(1)
            .mount(&server)
            .await;
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            Some(root.path()),
            None,
            |_, _| Ok(()),
        )
        .await
        .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn listed_and_streamed_caps_preserve_nonempty_slash_suffixed_objects() {
        let server = MockServer::start().await;
        let mut listed_large = object("listed-large", 1);
        listed_large["size"] = json!("11");
        let mut marker = object("marker/", 1);
        marker["size"] = json!("0");
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items":[listed_large, object("understated",1), object("payload/",1), marker, object("boundary",1)]})))
            .expect(1).mount(&server).await;
        for (key, body) in
            [("understated", "01234567890"), ("payload/", "key"), ("boundary", "0123456789")]
        {
            Mock::given(path(format!("/storage/v1/b/bucket/o/{}", key.replace('/', "%2F"))))
                .and(query_param("alt", "media"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        let mut seen = Vec::new();
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            None,
            Some(10),
            |key, data| {
                seen.push((key, data));
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            seen,
            [("payload/".into(), b"key".to_vec()), ("boundary".into(), b"0123456789".to_vec())]
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn replacement_metadata_is_size_checked_before_retrying_download() {
        let server = MockServer::start().await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"items":[object("changing",1)]})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(query_param("alt", "media"))
            .and(query_param("generation", "1"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let mut current = object("changing", 2);
        current["size"] = json!("11");
        Mock::given(path("/storage/v1/b/bucket/o/changing"))
            .and(query_param_is_missing("alt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(current))
            .expect(1)
            .mount(&server)
            .await;
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            None,
            Some(10),
            |_, _| panic!("oversized replacement must not be visited"),
        )
        .await
        .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn continuously_changing_generations_are_bounded_but_permission_errors_still_fail() {
        let server = MockServer::start().await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items":[object("changing.env",1)]})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(query_param("alt", "media"))
            .respond_with(ResponseTemplate::new(412).set_body_json(json!({
                "error": { "code": 412, "errors": [], "message": "object changed" },
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path("/storage/v1/b/bucket/o/changing.env"))
            .and(query_param_is_missing("alt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(object("changing.env", 2)))
            .expect(1)
            .mount(&server)
            .await;
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            None,
            None,
            |_, _| panic!("unstable object must not be visited"),
        )
        .await
        .unwrap();
        server.verify().await;
        server.reset().await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items":[object("private.env",1)]})),
            )
            .mount(&server)
            .await;
        Mock::given(query_param("alt", "media"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            visit_with_client(
                &client(&server),
                "bucket",
                &PathSelection::default(),
                None,
                None,
                |_, _| Ok(())
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn different_credentials_and_anonymous_do_not_share_or_replay_cached_objects() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "tok-a",
                "token_type": "Bearer",
                "expires_in": 3600,
            })))
            .mount(&server)
            .await;
        let creds_a = CredentialsFile::new_from_str(
            &json!({
                "type": "authorized_user",
                "client_id": "client-a",
                "client_secret": "secret-a",
                "refresh_token": "refresh-a",
                "token_uri": format!("{}/token", server.uri()),
            })
            .to_string(),
        )
        .unwrap();
        let config_a = ClientConfig::default().with_credentials(creds_a).await.unwrap();
        let client_a = Client::new(ClientConfig { storage_endpoint: server.uri(), ..config_a });

        Mock::given(path("/storage/v1/b/bucket/o"))
            .and(query_param_is_missing("pageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [object("secret.env", 1)],
                "nextPageToken": "p2"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(query_param("alt", "media"))
            .respond_with(ResponseTemplate::new(200).set_body_string("secret-a"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/storage/v1/b/bucket/o"))
            .and(query_param("pageToken", "p2"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;

        assert!(
            visit_with_client(
                &client_a,
                "bucket",
                &PathSelection::default(),
                Some(root.path()),
                None,
                |_, _| Ok(()),
            )
            .await
            .is_err()
        );
        server.verify().await;
        server.reset().await;

        // 1) Principal A gets 403 on resume -> must not replay cached objects.
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        let mut replayed = Vec::new();
        assert!(
            visit_with_client(
                &client_a,
                "bucket",
                &PathSelection::default(),
                Some(root.path()),
                None,
                |k, _| {
                    replayed.push(k);
                    Ok(())
                },
            )
            .await
            .is_err()
        );
        assert!(replayed.is_empty());
        server.verify().await;
        server.reset().await;

        // 2) Anonymous caller gets isolated cache namespace and does not see principal A's objects.
        Mock::given(path("/storage/v1/b/bucket/o"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let mut anon_seen = Vec::new();
        visit_with_client(
            &client(&server),
            "bucket",
            &PathSelection::default(),
            Some(root.path()),
            None,
            |k, _| {
                anon_seen.push(k);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert!(anon_seen.is_empty());
    }
}
