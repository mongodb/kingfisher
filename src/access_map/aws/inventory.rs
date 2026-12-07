//! Smithy runtime shared by the operation-specific AWS inventory clients.

use std::{
    error::Error as StdError,
    fmt::{self, Debug},
    marker::PhantomData,
};

use aws_runtime::{
    auth::{SigV4OperationSigningConfig, sigv4},
    invocation_id::InvocationIdInterceptor,
    recursion_detection::RecursionDetectionInterceptor,
    request_info::RequestInfoInterceptor,
    retries::classifiers::AwsErrorCodeClassifier,
    service_clock_skew::{
        DisableClockSkewCorrection, ServiceClockSkewClassifier, ServiceClockSkewInterceptor,
    },
    user_agent::{ApiMetadata, UserAgentInterceptor},
};
use aws_smithy_http::query::{Writer, fmt_string};
use aws_smithy_json::{
    deserialize::error::DeserializeError as JsonDecodeError,
    protocol::{aws_json_rpc::AwsJsonRpcProtocol, aws_rest_json_1::AwsRestJsonProtocol},
};
use aws_smithy_query::QueryWriter;
use aws_smithy_runtime::client::{
    defaults::{DefaultPluginParams, default_plugins},
    http::connection_poisoning::ConnectionPoisoningInterceptor,
    orchestrator::{self, AuthSchemeAndEndpointOrchestrationV2},
    retries::classifiers::{HttpStatusCodeClassifier, TransientErrorClassifier},
    stalled_stream_protection::StalledStreamProtectionInterceptor,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        auth::{
            AuthSchemeOptionResolverParams, SharedAuthSchemeOptionResolver,
            static_resolver::StaticAuthSchemeOptionResolver,
        },
        endpoint::{EndpointResolverParams, SharedEndpointResolver},
        interceptors::{
            Intercept,
            context::{
                BeforeSerializationInterceptorContextRef, Error, Input, Output, OutputOrError,
            },
        },
        orchestrator::{HttpRequest, HttpResponse, Metadata, OrchestratorError, SensitiveOutput},
        result::SdkError,
        runtime_components::RuntimeComponentsBuilder,
        runtime_plugin::{RuntimePlugins, StaticRuntimePlugin},
        ser_de::{
            DeserializeResponse, SerializeRequest, SharedRequestSerializer,
            SharedResponseDeserializer,
        },
    },
};
use aws_smithy_schema::protocol::ClientProtocolInner;
use aws_smithy_types::{
    body::SdkBody,
    config_bag::{ConfigBag, Layer},
    error::metadata::{Builder as ErrorMetadataBuilder, ErrorMetadata, ProvideErrorMetadata},
    retry::{ErrorKind, ProvideErrorKind},
};
use aws_smithy_xml::decode::{Document, XmlDecodeError, try_data};
use aws_types::{SdkConfig, SigningName, region::SigningRegion};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, MapAccess, Visitor, value::MapAccessDeserializer},
};

mod dynamodb;
mod endpoint;

pub(super) use endpoint::EndpointRules;

type ErrorParser = fn(&HttpResponse, &ConfigBag) -> Result<ErrorMetadataBuilder, BoxError>;
pub(super) type InventoryResult<T> = Result<T, Box<SdkError<ServiceError, HttpResponse>>>;

pub(super) struct Operation<Page, Request = Option<String>> {
    pub(super) service_id: &'static str,
    pub(super) signing_name: &'static str,
    pub(super) action: &'static str,
    pub(super) endpoint: EndpointRules,
    pub(super) sensitive_output: bool,
    pub(super) request: fn(Request) -> Result<HttpRequest, BoxError>,
    pub(super) parse_page: fn(&[u8]) -> Result<Page, BoxError>,
    pub(super) parse_error: ErrorParser,
}

pub(super) struct Client<Page, Request = Option<String>> {
    service_id: &'static str,
    action: &'static str,
    plugins: RuntimePlugins,
    operation: PhantomData<fn(Request) -> Page>,
}

impl<Page, Request> Client<Page, Request>
where
    Page: Debug + Send + Sync + 'static,
    Request: Debug + Send + Sync + 'static,
{
    pub(super) fn new(config: &SdkConfig, operation: Operation<Page, Request>) -> Self {
        let Operation {
            service_id,
            signing_name,
            action,
            endpoint,
            sensitive_output,
            request,
            parse_page,
            parse_error,
        } = operation;
        // Keep the same AWS transport defaults and share a retry quota within each region.
        let retry_partition = config
            .region()
            .map_or_else(|| signing_name.to_owned(), |r| format!("{signing_name}-{r}"));
        let behavior =
            config.behavior_version().unwrap_or_else(aws_config::BehaviorVersion::latest);
        let defaults = DefaultPluginParams::new()
            .with_retry_partition_name(retry_partition)
            .with_behavior_version(behavior)
            .with_is_aws_sdk(true);

        let mut layer = Layer::new(action);
        layer.store_put(Metadata::new(action, service_id));
        if sensitive_output {
            layer.store_put(SensitiveOutput);
        }
        layer.store_put(ApiMetadata::new(signing_name, env!("CARGO_PKG_VERSION")));
        let resolver = if endpoint == EndpointRules::DynamoDb {
            // DynamoDB resolves account-based endpoints after loading the same
            // identity it will sign with, including refreshed credentials.
            layer.store_put(AuthSchemeAndEndpointOrchestrationV2);
            SharedEndpointResolver::new(dynamodb::DynamoEndpoint::new(config))
        } else {
            layer.store_put(EndpointResolverParams::new(()));
            SharedEndpointResolver::new(endpoint::InventoryEndpoint::new(
                config,
                service_id,
                signing_name,
                endpoint,
            ))
        };
        layer.store_put(AuthSchemeOptionResolverParams::new(()));
        layer.store_put(SigningName::from_static(signing_name));
        layer.store_put(SigV4OperationSigningConfig::default());
        layer.store_put(SharedRequestSerializer::new(InventoryRequest(request)));
        layer.store_put(SharedResponseDeserializer::new(InventoryResponse {
            parse_page,
            parse_error,
        }));
        if let Some(region) = config.region().cloned() {
            layer.store_put(SigningRegion::from(region));
        }
        if let Some(retry) = config.retry_config().cloned() {
            layer.store_put(retry);
        }
        if let Some(timeout) = config.timeout_config().cloned() {
            layer.store_put(timeout);
        }
        if let Some(stalled_stream) = config.stalled_stream_protection() {
            layer.store_put(stalled_stream);
        }
        if let Some(disabled) = config.disable_clock_skew_correction() {
            layer.store_put(DisableClockSkewCorrection::from(disabled));
        }
        if let Some(preference) = config.auth_scheme_preference().cloned() {
            layer.store_put(preference);
        }
        if let Some(app_name) = config.app_name().cloned() {
            layer.store_put(app_name);
        }
        for framework in config.framework_metadata() {
            layer.store_append(framework.clone());
        }

        let mut components = RuntimeComponentsBuilder::new(action)
            .with_http_client(config.http_client())
            .with_time_source(config.time_source())
            .with_sleep_impl(config.sleep_impl())
            .with_identity_cache(config.identity_cache())
            .with_endpoint_resolver(Some(resolver))
            .with_auth_scheme(sigv4::SigV4AuthScheme::new())
            .with_auth_scheme_option_resolver(Some(SharedAuthSchemeOptionResolver::new(
                StaticAuthSchemeOptionResolver::new(vec![sigv4::SCHEME_ID]),
            )))
            .with_retry_classifier(HttpStatusCodeClassifier::default())
            .with_retry_classifier(TransientErrorClassifier::<ServiceError>::new())
            .with_retry_classifier(AwsErrorCodeClassifier::<ServiceError>::new())
            .with_retry_classifier(ServiceClockSkewClassifier::<ServiceError>::new());
        components.push_interceptor(ConnectionPoisoningInterceptor::new());
        components.push_interceptor(ServiceClockSkewInterceptor::new());
        components.push_interceptor(RequestInfoInterceptor::new());
        components.push_interceptor(UserAgentInterceptor::new());
        components.push_interceptor(InvocationIdInterceptor::new());
        components.push_interceptor(RecursionDetectionInterceptor::new());
        components.push_interceptor(StalledStreamProtectionInterceptor::default());
        if endpoint == EndpointRules::DynamoDb {
            components.push_interceptor(DynamoEndpointParams);
        }
        if let Some(provider) = config.credentials_provider() {
            components.set_identity_resolver(sigv4::SCHEME_ID, provider);
        }

        let plugins = RuntimePlugins::new()
            .with_client_plugins(default_plugins(defaults))
            .with_client_plugin(
                StaticRuntimePlugin::new()
                    .with_config(layer.freeze())
                    .with_runtime_components(components),
            );
        Self { service_id, action, plugins, operation: PhantomData }
    }

    pub(super) async fn send(&self, request: Request) -> InventoryResult<Page> {
        orchestrator::invoke(self.service_id, self.action, Input::erase(request), &self.plugins)
            .await
            .map(|output| output.downcast().expect("expected the operation inventory page"))
            .map_err(|error| {
                Box::new(error.map_service_error(|error| {
                    error.downcast().expect("expected an inventory service error")
                }))
            })
    }
}

#[derive(Debug)]
struct DynamoEndpointParams;

impl Intercept for DynamoEndpointParams {
    fn name(&self) -> &'static str {
        "DynamoEndpointParams"
    }

    fn read_before_execution(
        &self,
        _context: &BeforeSerializationInterceptorContextRef<'_>,
        cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        cfg.interceptor_state().store_put(EndpointResolverParams::new(()));
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct ServiceError {
    metadata: ErrorMetadata,
    source: Option<ResponseDecodeError>,
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.metadata.code() {
            Some(code) => write!(f, "unhandled error ({code})"),
            None => f.write_str("unhandled error"),
        }
    }
}

impl StdError for ServiceError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(match &self.source {
            Some(source) => source,
            None => &self.metadata,
        })
    }
}

impl ProvideErrorMetadata for ServiceError {
    fn meta(&self) -> &ErrorMetadata {
        &self.metadata
    }
}

impl ProvideErrorKind for ServiceError {
    fn code(&self) -> Option<&str> {
        self.metadata.code()
    }

    fn retryable_error_kind(&self) -> Option<ErrorKind> {
        None
    }
}

#[derive(Debug)]
pub(super) struct ResponseDecodeError {
    http_status: u16,
    problem: &'static str,
    location: Option<(usize, usize)>,
}

impl fmt::Display for ResponseDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "failed to parse AWS response (HTTP {}, {}", self.http_status, self.problem)?;
        if let Some((line, column)) = self.location {
            write!(f, " at line {line}, column {column}")?;
        }
        f.write_str(")")
    }
}

impl StdError for ResponseDecodeError {}

pub(super) fn response_decode_error<E: StdError + 'static>(
    error: &SdkError<E, HttpResponse>,
) -> Option<&ResponseDecodeError> {
    std::iter::successors(error.source(), |&source| source.source())
        .find_map(|source| source.downcast_ref())
}

#[derive(Debug)]
struct InventoryRequest<Request>(fn(Request) -> Result<HttpRequest, BoxError>);

impl<Request: Debug + Send + Sync + 'static> SerializeRequest for InventoryRequest<Request> {
    fn serialize_input(
        &self,
        input: Input,
        _config: &mut ConfigBag,
    ) -> Result<HttpRequest, BoxError> {
        (self.0)(input.downcast().expect("expected inventory operation input"))
    }
}

pub(super) fn query_request(
    action: &str,
    version: &str,
    cursor: &str,
    next_token: Option<String>,
) -> Result<HttpRequest, BoxError> {
    let mut body = String::new();
    let mut writer = QueryWriter::new(&mut body, action, version);
    if let Some(token) = next_token {
        writer.prefix(cursor).string(&token);
    }
    writer.finish();
    post(body, "application/x-www-form-urlencoded", None)
}

pub(super) fn aws_json_request(
    content_type: &'static str,
    target: &'static str,
    cursor: &'static str,
    token: Option<String>,
) -> Result<HttpRequest, BoxError> {
    let mut body = String::new();
    let mut writer = aws_smithy_json::serialize::JsonValueWriter::new(&mut body).start_object();
    if let Some(token) = token {
        writer.key(cursor).string(&token);
    }
    writer.finish();
    post(body, content_type, Some(target))
}

fn post(
    body: String,
    content_type: &'static str,
    target: Option<&'static str>,
) -> Result<HttpRequest, BoxError> {
    let mut request = http::Request::post("/")
        .header(http::header::CONTENT_TYPE, content_type)
        .header(http::header::CONTENT_LENGTH, body.len());
    if let Some(target) = target {
        request = request.header("x-amz-target", target);
    }
    Ok(request.body(SdkBody::from(body))?.try_into()?)
}

pub(super) fn rest_get(path: String) -> Result<HttpRequest, BoxError> {
    Ok(http::Request::get(path).body(SdkBody::empty())?.try_into()?)
}

pub(super) fn rest_page_request(
    path: &'static str,
    cursor: &'static str,
    token: Option<String>,
) -> Result<HttpRequest, BoxError> {
    let mut uri = path.to_owned();
    if let Some(token) = token {
        Writer::new(&mut uri).push_kv(cursor, &fmt_string(token));
    }
    rest_get(uri)
}

// Derived Serde structs accept positional arrays as well as maps. AWS
// represents these records only as objects, including inside lists.
#[derive(Debug)]
pub(super) struct JsonObject<T>(pub(super) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an AWS JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

pub(super) fn parse_json_object<T: DeserializeOwned>(body: &[u8]) -> Result<T, BoxError> {
    let body = if body.is_empty() { b"{}" } else { body };
    let JsonObject(value) = serde_json::from_slice(body)?;
    Ok(value)
}

pub(super) fn json_1_0_error(
    response: &HttpResponse,
    cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    checked_json_error(AwsJsonRpcProtocol::aws_json_1_0().parse_error_metadata(response, cfg)?)
}

pub(super) fn json_1_0_query_compatible_error(
    response: &HttpResponse,
    cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    // The Smithy JSON envelope parser also handles x-amzn-query-error.
    json_1_0_error(response, cfg)
}

pub(super) fn json_1_1_error(
    response: &HttpResponse,
    cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    checked_json_error(AwsJsonRpcProtocol::aws_json_1_1().parse_error_metadata(response, cfg)?)
}

pub(super) fn rest_json_error(
    response: &HttpResponse,
    cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    checked_json_error(AwsRestJsonProtocol::new().parse_error_metadata(response, cfg)?)
}

fn checked_json_error(builder: ErrorMetadataBuilder) -> Result<ErrorMetadataBuilder, BoxError> {
    let metadata = builder.build();
    if metadata.code().is_none() {
        return Err("AWS JSON response did not identify an error type".into());
    }
    Ok(metadata.into_builder())
}

pub(super) fn wrapped_xml_error(
    response: &HttpResponse,
    _cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    let mut document =
        Document::try_from(response.body().bytes().expect("Smithy loaded the response body"))?;
    let mut root = document.root_element()?;
    let mut metadata = ErrorMetadata::builder();
    while let Some(mut error) = root.next_tag() {
        if !error.start_el().matches("Error") {
            continue;
        }
        while let Some(mut field) = error.next_tag() {
            match field.start_el().local() {
                "Code" => metadata = metadata.code(try_data(&mut field)?),
                "Message" => metadata = metadata.message(try_data(&mut field)?),
                _ => {}
            }
        }
    }
    Ok(metadata)
}

#[derive(Debug)]
struct InventoryResponse<Page> {
    parse_page: fn(&[u8]) -> Result<Page, BoxError>,
    parse_error: ErrorParser,
}

impl<Page: Debug + Send + Sync + 'static> DeserializeResponse for InventoryResponse<Page> {
    fn deserialize_nonstreaming_with_config(
        &self,
        response: &HttpResponse,
        cfg: &ConfigBag,
    ) -> OutputOrError {
        let body = response.body().bytes().expect("Smithy loaded the response body");
        if response.status().is_success() {
            return (self.parse_page)(body)
                .map(Output::erase)
                .map_err(|error| decode_error(response, error.as_ref()));
        }
        let builder = (self.parse_error)(response, cfg)
            .map_err(|error| decode_error(response, error.as_ref()))?;
        let metadata = aws_types::request_id::apply_request_id(builder, response.headers()).build();
        Err(OrchestratorError::operation(Error::erase(ServiceError { metadata, source: None })))
    }
}

fn decode_error(
    response: &HttpResponse,
    error: &(dyn StdError + 'static),
) -> OrchestratorError<Error> {
    let is_xml = error.is::<XmlDecodeError>();
    // Parsers can include values from the response body in their errors.
    let (problem, location) = if let Some(error) = error.downcast_ref::<serde_json::Error>() {
        use serde_json::error::Category;

        let problem = match error.classify() {
            Category::Eof => "incomplete JSON",
            Category::Data => "invalid JSON field",
            Category::Syntax | Category::Io => "invalid JSON",
        };
        (problem, Some((error.line(), error.column())))
    } else if is_xml {
        ("invalid XML", None)
    } else if error.is::<JsonDecodeError>() {
        ("invalid JSON", None)
    } else {
        ("invalid response body", None)
    };
    let error = ResponseDecodeError { http_status: response.status().as_u16(), problem, location };

    // Preserve the Query adapters' unhandled service-error classification while
    // matching generated JSON clients' response-error handling for decode failures.
    if is_xml {
        OrchestratorError::operation(Error::erase(ServiceError {
            metadata: ErrorMetadata::default(),
            source: Some(error),
        }))
    } else {
        OrchestratorError::response(Box::new(error))
    }
}

#[cfg(test)]
mod tests {
    use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
    use aws_smithy_types::retry::RetryConfig;
    use aws_types::region::Region;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    use super::*;
    use crate::access_map::aws::json_inventory::LIST_QUEUES;

    #[tokio::test]
    async fn malformed_response_keeps_sanitized_parse_diagnostics() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"QueueUrls":"response-field-value"}"#),
            )
            .expect(1)
            .mount(&server)
            .await;
        let config = SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
                "AKIAIOSFODNN7EXAMPLE",
                "fixture-secret",
                None,
                None,
                "test",
            )))
            .endpoint_url(server.uri())
            .retry_config(RetryConfig::disabled())
            .build();

        let error = Client::new(&config, LIST_QUEUES).send(None).await.unwrap_err();
        assert!(matches!(error.as_ref(), SdkError::ResponseError(_)));
        let diagnostic = response_decode_error(&error).unwrap().to_string();
        assert!(
            diagnostic.starts_with(
                "failed to parse AWS response (HTTP 200, invalid JSON field at line 1"
            )
        );
        assert!(!diagnostic.contains("response-field-value"));
    }
}
