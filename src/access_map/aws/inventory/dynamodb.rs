//! DynamoDB ListTables routing from the service's 1.139.0 endpoint rules.

use std::mem;

use aws_credential_types::attributes::AccountId;
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        endpoint::{
            EndpointFuture, EndpointResolverParams, ResolveEndpoint, error::ResolveEndpointError,
        },
        identity::Identity,
    },
};
use aws_smithy_types::{
    Document,
    endpoint::{Endpoint, EndpointAuthScheme},
};
use aws_types::{SdkConfig, endpoint_config::AccountIdEndpointMode};

use super::endpoint::{endpoint_override, partition, valid_host_label, validated_region};

const MISSING_REGION: &str = "Invalid Configuration: Missing Region";
const MISSING_ACCOUNT_ID: &str =
    "AccountIdEndpointMode is required but no AccountID was provided or able to be loaded";
const INVALID_ACCOUNT_ID: &str = "Credentials-sourced account ID parameter is invalid";

#[derive(Debug)]
pub(super) struct DynamoEndpoint(Result<Routing, String>);

#[derive(Debug)]
enum Routing {
    Fixed(Endpoint),
    Account { suffix: String, fallback: Option<Endpoint> },
}

#[derive(Debug)]
struct ResolvedAccount(Option<AccountId>);

impl DynamoEndpoint {
    pub(super) fn new(config: &SdkConfig) -> Self {
        Self(routing(config))
    }

    fn resolve(&self, account: Option<&AccountId>) -> Result<Endpoint, ResolveEndpointError> {
        match self.0.as_ref().map_err(|error| ResolveEndpointError::message(error.clone()))? {
            Routing::Fixed(endpoint) => Ok(endpoint.clone()),
            Routing::Account { suffix, fallback } => match account {
                Some(account) if valid_host_label(account.as_str()) => Ok(Endpoint::builder()
                    .url(format!("https://{}{suffix}", account.as_str()))
                    .property("metricValues", vec![Document::from("O")])
                    .build()),
                Some(_) => Err(ResolveEndpointError::message(INVALID_ACCOUNT_ID)),
                None => fallback
                    .clone()
                    .ok_or_else(|| ResolveEndpointError::message(MISSING_ACCOUNT_ID)),
            },
        }
    }
}

impl ResolveEndpoint for DynamoEndpoint {
    fn finalize_params(&self, params: &mut EndpointResolverParams) -> Result<(), BoxError> {
        // V2 endpoint orchestration supplies the identity selected for this signing attempt.
        // Keep only its account ID before the runtime logs the endpoint parameters.
        let account = params
            .get_property_mut::<Identity>()
            .map(|identity| mem::replace(identity, Identity::new((), None)))
            .and_then(|identity| identity.property::<AccountId>().cloned());
        params.set_property(ResolvedAccount(account));
        Ok(())
    }

    fn resolve_endpoint<'a>(&'a self, params: &'a EndpointResolverParams) -> EndpointFuture<'a> {
        let account =
            params.get_property::<ResolvedAccount>().and_then(|account| account.0.as_ref());
        EndpointFuture::ready(self.resolve(account).map_err(Into::into))
    }
}

fn routing(config: &SdkConfig) -> Result<Routing, String> {
    let region = validated_region(config)?;
    let fips = config.use_fips().unwrap_or_default();
    let dual_stack = config.use_dual_stack().unwrap_or_default();
    if let Some(url) = endpoint_override(config, "DynamoDB") {
        return custom_endpoint(url, region, fips, dual_stack).map(Routing::Fixed);
    }

    let region = region.ok_or(MISSING_REGION)?;
    let partition = partition(region)?;
    if region == "local" {
        return local_endpoint(fips, dual_stack).map(Routing::Fixed);
    }
    if fips && dual_stack && !(partition.supports_fips && partition.supports_dual_stack) {
        return Err(
            "FIPS and DualStack are enabled, but this partition does not support one or both"
                .into(),
        );
    }
    if fips && !partition.supports_fips {
        return Err("FIPS is enabled but this partition does not support FIPS".into());
    }
    if dual_stack && !partition.supports_dual_stack {
        return Err("DualStack is enabled but this partition does not support DualStack".into());
    }

    let mode = config.account_id_endpoint_mode().cloned().unwrap_or_default();
    let account_region = partition.name == "aws"
        || matches!(region, "cn-north-1" | "cn-northwest-1" | "us-gov-east-1" | "us-gov-west-1");
    if mode == AccountIdEndpointMode::Required {
        if fips {
            return Err("Invalid Configuration: AccountIdEndpointMode is required and FIPS is enabled, but FIPS account endpoints are not supported".into());
        }
        if !account_region {
            return Err("Invalid Configuration: AccountIdEndpointMode is required but account endpoints are not supported in this region".into());
        }
    }

    let suffix = if dual_stack { partition.dual_stack_dns_suffix } else { partition.dns_suffix };
    let service = if fips && (dual_stack || partition.name != "aws-us-gov") {
        "dynamodb-fips"
    } else {
        "dynamodb"
    };
    let regional = Endpoint::builder().url(format!("https://{service}.{region}.{suffix}")).build();
    if account_region && !fips && mode != AccountIdEndpointMode::Disabled {
        return Ok(Routing::Account {
            suffix: format!(".ddb.{region}.{suffix}"),
            fallback: (mode != AccountIdEndpointMode::Required).then_some(regional),
        });
    }
    Ok(Routing::Fixed(regional))
}

fn custom_endpoint(
    url: String,
    region: Option<&str>,
    fips: bool,
    dual_stack: bool,
) -> Result<Endpoint, String> {
    if fips {
        return Err("Invalid Configuration: FIPS and custom endpoint are not supported".into());
    }
    if dual_stack {
        return Err("Invalid Configuration: Dualstack and custom endpoint are not supported".into());
    }
    // The generated rule recognizes the standard dual-stack authority as an override mistake.
    // Keep the original URL, including its path, for every other override.
    if let Some(region) = region
        && let Ok(partition) = partition(region)
        && let Ok(uri) = url.parse::<http::Uri>()
        && uri.query().is_none()
        && let Ok(parsed) = url::Url::parse(&url)
        && matches!(parsed.scheme(), "http" | "https")
        && uri.authority().is_some_and(|authority| {
            authority.as_str() == format!("dynamodb.{region}.{}", partition.dual_stack_dns_suffix)
        })
    {
        return Err("Endpoint override is not supported for dual-stack endpoints. Please enable dual-stack functionality by enabling the configuration. For more details, see: https://docs.aws.amazon.com/sdkref/latest/guide/feature-endpoints.html".into());
    }
    Ok(Endpoint::builder().url(url).build())
}

fn local_endpoint(fips: bool, dual_stack: bool) -> Result<Endpoint, String> {
    if fips {
        return Err("Invalid Configuration: FIPS and local endpoint are not supported".into());
    }
    if dual_stack {
        return Err("Invalid Configuration: Dualstack and local endpoint are not supported".into());
    }
    Ok(Endpoint::builder()
        .url("http://localhost:8000")
        .auth_scheme(
            EndpointAuthScheme::with_capacity("sigv4", 2)
                .put("signingName", "dynamodb")
                .put("signingRegion", "us-east-1"),
        )
        .build())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use aws_credential_types::{
        Credentials,
        provider::{ProvideCredentials, SharedCredentialsProvider, future},
    };
    use aws_smithy_runtime_api::{
        client::{
            http::{HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn},
            orchestrator::{HttpRequest, HttpResponse},
        },
        http::StatusCode,
    };
    use aws_smithy_types::{body::SdkBody, retry::RetryConfig};
    use aws_types::region::Region;

    use super::super::{super::json_inventory::LIST_TABLES, Client};
    use super::*;

    #[test]
    fn rejects_invalid_region_before_resolving_any_dynamodb_route() {
        let config = SdkConfig::builder().region(Region::new("us-east-1/escape")).build();
        let override_config = config.to_builder().endpoint_url("https://fixture.invalid").build();
        for config in [&config, &override_config] {
            assert!(routing(config).unwrap_err().contains("region` - must be a valid host label"));
        }
    }

    #[tokio::test]
    async fn inventory_pages_route_and_sign_with_the_same_cached_identity() {
        #[derive(Debug, Clone, Default)]
        struct Recorder(Arc<Mutex<Vec<HttpRequest>>>);

        impl HttpConnector for Recorder {
            fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
                let mut requests = self.0.lock().unwrap();
                let body = if requests.is_empty() {
                    r#"{"TableNames":["first"],"LastEvaluatedTableName":"first"}"#
                } else {
                    r#"{"TableNames":["second"]}"#
                };
                requests.push(request);
                HttpConnectorFuture::ready(Ok(HttpResponse::new(
                    StatusCode::try_from(200).unwrap(),
                    SdkBody::from(body),
                )))
            }
        }

        #[derive(Debug, Clone, Default)]
        struct Provider(Arc<AtomicUsize>);

        impl ProvideCredentials for Provider {
            fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
            where
                Self: 'a,
            {
                self.0.fetch_add(1, Ordering::Relaxed);
                future::ProvideCredentials::ready(Ok(Credentials::builder()
                    .access_key_id("AKIAIOSFODNN7EXAMPLE")
                    .secret_access_key("fixture-secret")
                    .session_token("fixture-session")
                    .account_id("123456789012")
                    .provider_name("test")
                    .build()))
            }
        }

        let provider = Provider::default();
        let recorder = Recorder::default();
        let connector = SharedHttpConnector::new(recorder.clone());
        let config = SdkConfig::builder()
            .region(Region::new("us-west-2"))
            .account_id_endpoint_mode(AccountIdEndpointMode::Required)
            .credentials_provider(SharedCredentialsProvider::new(provider.clone()))
            .http_client(http_client_fn(move |_, _| connector.clone()))
            .retry_config(RetryConfig::disabled())
            .build();
        let client = Client::new(&config, LIST_TABLES);
        let first = client.send(None).await.unwrap();
        assert_eq!(first.items, ["first"]);
        let second = client.send(first.next_token).await.unwrap();
        assert_eq!(second.items, ["second"]);
        assert_eq!(second.next_token, None);
        assert_eq!(provider.0.load(Ordering::Relaxed), 1);

        let requests = recorder.0.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests.iter() {
            assert_eq!(request.uri(), "https://123456789012.ddb.us-west-2.amazonaws.com/");
            let auth = request.headers().get("authorization").unwrap();
            assert!(auth.contains("Credential=AKIAIOSFODNN7EXAMPLE/"));
            assert!(auth.contains("/us-west-2/dynamodb/aws4_request"));
            assert_eq!(request.headers().get("x-amz-security-token"), Some("fixture-session"));
        }
        assert_eq!(requests[0].body().bytes(), Some(b"{}".as_slice()));
        assert_eq!(
            requests[1].body().bytes(),
            Some(br#"{"ExclusiveStartTableName":"first"}"#.as_slice())
        );
    }

    #[tokio::test]
    async fn routes_with_the_current_signing_identity_account() {
        let endpoint = DynamoEndpoint::new(
            &SdkConfig::builder().region(Region::new("cn-north-1")).use_dual_stack(true).build(),
        );
        let mut params = EndpointResolverParams::new(());
        for (account, url) in [
            (
                Some("123456789012"),
                "https://123456789012.ddb.cn-north-1.api.amazonwebservices.com.cn",
            ),
            (
                Some("987654321098"),
                "https://987654321098.ddb.cn-north-1.api.amazonwebservices.com.cn",
            ),
            (None, "https://dynamodb.cn-north-1.api.amazonwebservices.com.cn"),
        ] {
            let mut identity = Identity::builder().data("fixture");
            if let Some(account) = account {
                identity.set_property(AccountId::from(account));
            }
            params.set_property(identity.build().unwrap());
            endpoint.finalize_params(&mut params).unwrap();
            assert!(params.get_property::<Identity>().unwrap().data::<&str>().is_none());
            assert_eq!(endpoint.resolve_endpoint(&params).await.unwrap().url(), url);
        }
    }

    #[test]
    fn account_modes_match_partition_and_fips_constraints() {
        use AccountIdEndpointMode::{Disabled, Preferred, Required};
        let account = AccountId::from("123456789012");
        let invalid = AccountId::from("123.credentials.invalid");
        for (region, mode, fips, account, expected) in [
            (
                "us-east-1",
                Preferred,
                false,
                Some(&account),
                Ok("https://123456789012.ddb.us-east-1.amazonaws.com"),
            ),
            (
                "us-east-1",
                Disabled,
                false,
                Some(&account),
                Ok("https://dynamodb.us-east-1.amazonaws.com"),
            ),
            ("us-east-1", Preferred, false, Some(&invalid), Err(INVALID_ACCOUNT_ID)),
            ("us-east-1", Required, false, None, Err(MISSING_ACCOUNT_ID)),
            (
                "us-gov-west-1",
                Required,
                false,
                Some(&account),
                Ok("https://123456789012.ddb.us-gov-west-1.amazonaws.com"),
            ),
            (
                "us-gov-west-1",
                Preferred,
                true,
                Some(&account),
                Ok("https://dynamodb.us-gov-west-1.amazonaws.com"),
            ),
            (
                "cn-northwest-1",
                Required,
                false,
                Some(&account),
                Ok("https://123456789012.ddb.cn-northwest-1.amazonaws.com.cn"),
            ),
            (
                "eusc-de-east-1",
                Preferred,
                false,
                Some(&account),
                Ok("https://dynamodb.eusc-de-east-1.amazonaws.eu"),
            ),
            (
                "us-iso-east-1",
                Required,
                false,
                Some(&account),
                Err("account endpoints are not supported in this region"),
            ),
            (
                "us-iso-east-1",
                Required,
                true,
                Some(&account),
                Err("FIPS account endpoints are not supported"),
            ),
        ] {
            let config = SdkConfig::builder()
                .region(Region::new(region))
                .account_id_endpoint_mode(mode)
                .use_fips(fips)
                .build();
            let endpoint = DynamoEndpoint::new(&config).resolve(account);
            match expected {
                Ok(url) => assert_eq!(endpoint.unwrap().url(), url),
                Err(error) => assert!(endpoint.unwrap_err().to_string().contains(error)),
            }
        }
    }

    #[test]
    fn local_signing_and_custom_endpoint_exceptions_are_scoped() {
        let config = SdkConfig::builder().region(Region::new("local")).build();
        let endpoint = DynamoEndpoint::new(&config).resolve(None).unwrap();
        assert_eq!(endpoint.url(), "http://localhost:8000");
        let auth = &endpoint.auth_schemes()[0];
        assert_eq!(auth.name(), "sigv4");
        assert_eq!(auth.get("signingName"), Some(&Document::from("dynamodb")));
        assert_eq!(auth.get("signingRegion"), Some(&Document::from("us-east-1")));
        let fips = config.to_builder().use_fips(true).build();
        assert!(
            DynamoEndpoint::new(&fips)
                .resolve(None)
                .unwrap_err()
                .to_string()
                .contains("FIPS and local endpoint")
        );

        let override_url = "http://localhost:1234/custom";
        let overridden = config.to_builder().endpoint_url(override_url).build();
        let endpoint = DynamoEndpoint::new(&overridden).resolve(None).unwrap();
        assert_eq!(endpoint.url(), override_url);
        assert!(endpoint.auth_schemes().is_empty());

        let dualstack = config
            .to_builder()
            .region(Region::new("us-east-1"))
            .endpoint_url("https://dynamodb.us-east-1.api.aws/")
            .build();
        assert!(
            DynamoEndpoint::new(&dualstack)
                .resolve(None)
                .unwrap_err()
                .to_string()
                .contains("Endpoint override is not supported for dual-stack endpoints")
        );
    }
}
