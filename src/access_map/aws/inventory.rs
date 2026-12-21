//! Lightweight AWS protocol client shared by the operation-specific AWS inventory clients.

use std::{
    borrow::Cow,
    error::Error as StdError,
    fmt::{self, Debug},
    marker::PhantomData,
    time::{Duration, SystemTime},
};

use aws_credential_types::{
    Credentials,
    attributes::AccountId,
    provider::{ProvideCredentials, SharedCredentialsProvider},
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        endpoint::{EndpointResolverParams, ResolveEndpoint, SharedEndpointResolver},
        http::{HttpConnector, HttpConnectorSettings, SharedHttpConnector},
        identity::Identity,
        orchestrator::{HttpRequest, HttpResponse},
        result::{ConnectorError, SdkError},
    },
};
use aws_smithy_types::{
    Document as SmithyDocument,
    body::SdkBody,
    config_bag::ConfigBag,
    error::metadata::{Builder as ErrorMetadataBuilder, ErrorMetadata, ProvideErrorMetadata},
    retry::{ErrorKind, ProvideErrorKind, RetryConfig},
    timeout::TimeoutConfig,
};
use aws_types::{SdkConfig, region::Region};
use http::header::{HeaderName, HeaderValue, USER_AGENT};
use http_body_util::BodyExt;
use kingfisher_scanner::validation::GLOBAL_USER_AGENT;
use quick_xml::{Reader, events::Event};
use tokio::sync::Mutex;

mod dynamodb;
mod endpoint;

pub(super) use endpoint::EndpointRules;

type ErrorParser = fn(&HttpResponse, &ConfigBag) -> Result<ErrorMetadataBuilder, BoxError>;
pub(super) type InventoryResult<T> = Result<T, Box<SdkError<ServiceError, HttpResponse>>>;

/// Minimal DOM-style XML decoder matching the subset of `aws_smithy_xml::decode`
/// used by Kingfisher's AWS Query/S3 XML parsers.
pub(crate) mod xml_dom {
    use super::*;

    #[derive(Debug)]
    pub(crate) struct XmlDecodeError(String);

    impl XmlDecodeError {
        pub(crate) fn custom(msg: impl Into<String>) -> Self {
            Self(msg.into())
        }
    }

    impl fmt::Display for XmlDecodeError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl StdError for XmlDecodeError {}

    #[derive(Debug)]
    struct XmlNode {
        local: String,
        text: String,
        has_child_elements: bool,
        children: Vec<XmlNode>,
    }

    #[derive(Debug)]
    pub(crate) struct Document {
        root: XmlNode,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct StartEl<'a> {
        local: &'a str,
    }

    impl<'a> StartEl<'a> {
        pub(crate) fn local(&self) -> &'a str {
            self.local
        }

        pub(crate) fn matches(&self, name: &str) -> bool {
            self.local == name
        }
    }

    #[derive(Debug)]
    pub(crate) struct ScopedDecoder<'a, 'b> {
        node: &'a XmlNode,
        cursor: usize,
        _marker: PhantomData<&'b ()>,
    }

    impl<'a> ScopedDecoder<'a, '_> {
        pub(crate) fn start_el(&self) -> StartEl<'a> {
            StartEl { local: &self.node.local }
        }

        pub(crate) fn next_tag(&mut self) -> Option<ScopedDecoder<'a, '_>> {
            let child = self.node.children.get(self.cursor)?;
            self.cursor += 1;
            Some(ScopedDecoder { node: child, cursor: 0, _marker: PhantomData })
        }
    }

    const MAX_XML_DEPTH: usize = 128;
    const MAX_XML_NODES: usize = 100_000;

    impl Document {
        pub(crate) fn try_from(bytes: &[u8]) -> Result<Self, XmlDecodeError> {
            let xml = std::str::from_utf8(bytes)
                .map_err(|err| XmlDecodeError::custom(err.to_string()))?;
            let mut reader = Reader::from_str(xml);
            reader.config_mut().check_end_names = true;

            let mut stack: Vec<XmlNode> = Vec::new();
            let mut root: Option<XmlNode> = None;
            let mut node_count: usize = 0;

            loop {
                match reader.read_event() {
                    Ok(Event::Start(e)) => {
                        let local = e.local_name().as_ref().to_owned();
                        if stack.is_empty() && root.is_some() {
                            return Err(XmlDecodeError::custom("multiple root XML elements"));
                        }
                        if stack.len() >= MAX_XML_DEPTH {
                            return Err(XmlDecodeError::custom("XML nesting depth limit exceeded"));
                        }
                        node_count += 1;
                        if node_count > MAX_XML_NODES {
                            return Err(XmlDecodeError::custom("XML element count limit exceeded"));
                        }
                        stack.push(XmlNode {
                            local,
                            text: String::new(),
                            has_child_elements: false,
                            children: Vec::new(),
                        });
                    }
                    Ok(Event::Empty(e)) => {
                        let local = e.local_name().as_ref().to_owned();
                        if stack.len() >= MAX_XML_DEPTH {
                            return Err(XmlDecodeError::custom("XML nesting depth limit exceeded"));
                        }
                        node_count += 1;
                        if node_count > MAX_XML_NODES {
                            return Err(XmlDecodeError::custom("XML element count limit exceeded"));
                        }
                        let node = XmlNode {
                            local,
                            text: String::new(),
                            has_child_elements: false,
                            children: Vec::new(),
                        };
                        if let Some(parent) = stack.last_mut() {
                            parent.has_child_elements = true;
                            parent.children.push(node);
                        } else if root.is_none() {
                            root = Some(node);
                        } else {
                            return Err(XmlDecodeError::custom("multiple root XML elements"));
                        }
                    }
                    Ok(Event::Text(e)) => {
                        let text = e.xml_content(quick_xml::XmlVersion::default());
                        if let Some(current) = stack.last_mut() {
                            current.text.push_str(&text);
                        } else if !text.trim().is_empty() {
                            return Err(XmlDecodeError::custom("unexpected text outside root"));
                        }
                    }
                    Ok(Event::GeneralRef(e)) => {
                        let resolved = e
                            .resolve_char_ref()
                            .map_err(|err| XmlDecodeError::custom(err.to_string()))?;
                        let piece: Cow<'_, str> = if let Some(ch) = resolved {
                            Cow::Owned(ch.to_string())
                        } else {
                            let name = e.xml_content(quick_xml::XmlVersion::default());
                            match name.as_ref() {
                                "amp" => Cow::Borrowed("&"),
                                "lt" => Cow::Borrowed("<"),
                                "gt" => Cow::Borrowed(">"),
                                "quot" => Cow::Borrowed("\""),
                                "apos" => Cow::Borrowed("'"),
                                other => {
                                    return Err(XmlDecodeError::custom(format!(
                                        "unknown XML entity &{other};"
                                    )));
                                }
                            }
                        };
                        if let Some(current) = stack.last_mut() {
                            current.text.push_str(&piece);
                        } else if !piece.trim().is_empty() {
                            return Err(XmlDecodeError::custom("unexpected entity outside root"));
                        }
                    }
                    Ok(Event::CData(e)) => {
                        let text = e.xml_content(quick_xml::XmlVersion::default());
                        if let Some(current) = stack.last_mut() {
                            current.text.push_str(&text);
                        } else if !text.trim().is_empty() {
                            return Err(XmlDecodeError::custom("unexpected CDATA outside root"));
                        }
                    }
                    Ok(Event::End(_)) => {
                        let node = stack
                            .pop()
                            .ok_or_else(|| XmlDecodeError::custom("unexpected closing tag"))?;
                        if let Some(parent) = stack.last_mut() {
                            parent.has_child_elements = true;
                            parent.children.push(node);
                        } else {
                            root = Some(node);
                        }
                    }
                    Ok(Event::Eof) => break,
                    Ok(Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_)) => {}
                    Err(err) => return Err(XmlDecodeError::custom(err.to_string())),
                }
            }

            if !stack.is_empty() {
                return Err(XmlDecodeError::custom("unclosed XML element"));
            }
            let root = root.ok_or_else(|| XmlDecodeError::custom("empty XML document"))?;
            Ok(Self { root })
        }

        pub(crate) fn root_element(&mut self) -> Result<ScopedDecoder<'_, '_>, XmlDecodeError> {
            Ok(ScopedDecoder { node: &self.root, cursor: 0, _marker: PhantomData })
        }
    }

    pub(crate) fn try_data<'a>(
        tag: &mut ScopedDecoder<'a, '_>,
    ) -> Result<Cow<'a, str>, XmlDecodeError> {
        if tag.node.has_child_elements {
            return Err(XmlDecodeError::custom("expected text data, found nested XML element"));
        }
        Ok(Cow::Borrowed(&tag.node.text))
    }
}

use xml_dom::{Document, XmlDecodeError, try_data};

/// Percent-encode a string per RFC 3986 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`).
pub(super) fn percent_encode_aws(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(super) struct QueryParamWriter<'a> {
    out: &'a mut String,
    has_query: bool,
}

impl<'a> QueryParamWriter<'a> {
    pub(super) fn new(out: &'a mut String) -> Self {
        let has_query = out.contains('?');
        Self { out, has_query }
    }

    pub(super) fn push_kv(&mut self, key: &str, encoded_value: &str) {
        self.out.push(if self.has_query { '&' } else { '?' });
        self.has_query = true;
        self.out.push_str(key);
        self.out.push('=');
        self.out.push_str(encoded_value);
    }
}

pub(super) struct QueryFormWriter<'a> {
    out: &'a mut String,
}

impl<'a> QueryFormWriter<'a> {
    pub(super) fn new(out: &'a mut String, action: &str, version: &str) -> Self {
        out.push_str("Action=");
        out.push_str(&percent_encode_aws(action));
        out.push_str("&Version=");
        out.push_str(&percent_encode_aws(version));
        Self { out }
    }

    pub(super) fn param(&mut self, key: &str, value: &str) {
        self.out.push('&');
        self.out.push_str(key);
        self.out.push('=');
        self.out.push_str(&percent_encode_aws(value));
    }
}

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
    inner: ClientCore,
    request: fn(Request) -> Result<HttpRequest, BoxError>,
    parse_page: fn(&[u8]) -> Result<Page, BoxError>,
    parse_error: ErrorParser,
    operation: PhantomData<fn(Request) -> Page>,
}

struct ClientCore {
    signing_name: &'static str,
    endpoint_rules: EndpointRules,
    resolver: SharedEndpointResolver,
    signing_region: Option<Region>,
    credentials_provider: Option<SharedCredentialsProvider>,
    cached_credentials: Mutex<Option<Credentials>>,
    connector: Result<SharedHttpConnector, String>,
    retry_config: RetryConfig,
    timeout_config: Option<TimeoutConfig>,
}

impl ClientCore {
    fn new(
        config: &SdkConfig,
        service_id: &'static str,
        signing_name: &'static str,
        endpoint_rules: EndpointRules,
    ) -> Self {
        let resolver = if endpoint_rules == EndpointRules::DynamoDb {
            SharedEndpointResolver::new(dynamodb::DynamoEndpoint::new(config))
        } else {
            SharedEndpointResolver::new(endpoint::InventoryEndpoint::new(
                config,
                service_id,
                signing_name,
                endpoint_rules,
            ))
        };
        let signing_region = if endpoint_rules == EndpointRules::IamGlobal {
            endpoint::iam_signing_region(config)
        } else {
            config.region().cloned()
        };
        let connector_settings = {
            let mut b = HttpConnectorSettings::builder();
            if let Some(tc) = config.timeout_config() {
                if let Some(d) = tc.connect_timeout() {
                    b.set_connect_timeout(Some(d));
                }
                if let Some(d) = tc.read_timeout() {
                    b.set_read_timeout(Some(d));
                }
            }
            b.build()
        };
        let connector =
            kingfisher_scanner::validation::aws::smithy_http_connector(config, &connector_settings);
        let retry_config = config.retry_config().cloned().unwrap_or_else(RetryConfig::standard);

        Self {
            signing_name,
            endpoint_rules,
            resolver,
            signing_region,
            credentials_provider: config.credentials_provider(),
            cached_credentials: Mutex::new(None),
            connector,
            retry_config,
            timeout_config: config.timeout_config().cloned(),
        }
    }

    async fn resolve_credentials(&self) -> Result<Credentials, BoxError> {
        let mut guard = self.cached_credentials.lock().await;
        let now = SystemTime::now();
        if let Some(creds) = guard.as_ref() {
            let still_fresh = creds
                .expiry()
                .map(|exp| exp.duration_since(now).unwrap_or_default() > Duration::from_secs(60))
                .unwrap_or(true);
            if still_fresh {
                return Ok(creds.clone());
            }
        }
        let provider = self
            .credentials_provider
            .as_ref()
            .ok_or_else(|| BoxError::from("no AWS credentials provider configured"))?;
        let creds = provider.provide_credentials().await?;
        *guard = Some(creds.clone());
        Ok(creds)
    }

    #[inline(never)]
    async fn send_raw(
        &self,
        template: HttpRequest,
        parse_error: ErrorParser,
    ) -> InventoryResult<HttpResponse> {
        let method = template.method().to_owned();
        let rel_uri = template.uri().to_owned();
        let base_headers: Vec<(String, String)> =
            template.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        let body_bytes: Vec<u8> = if let Some(b) = template.body().bytes() {
            b.to_vec()
        } else {
            template
                .into_body()
                .collect()
                .await
                .map_err(|err| Box::new(SdkError::construction_failure(err)))?
                .to_bytes()
                .to_vec()
        };

        let creds = self
            .resolve_credentials()
            .await
            .map_err(|err| Box::new(SdkError::construction_failure(err)))?;

        let mut params = EndpointResolverParams::new(());
        if self.endpoint_rules == EndpointRules::DynamoDb {
            let mut id_builder = Identity::builder().data(creds.clone());
            if let Some(account_id) = creds.account_id() {
                id_builder.set_property(AccountId::from(account_id.as_str().to_owned()));
            }
            let identity =
                id_builder.build().map_err(|err| Box::new(SdkError::construction_failure(err)))?;
            params.set_property(identity);
            self.resolver
                .finalize_params(&mut params)
                .map_err(|err| Box::new(SdkError::construction_failure(err)))?;
        }
        let endpoint = self
            .resolver
            .resolve_endpoint(&params)
            .await
            .map_err(|err| Box::new(SdkError::construction_failure(err)))?;

        let (signing_region, signing_name) =
            resolve_signing_scope(&endpoint, self.signing_region.as_ref(), self.signing_name);
        let full_uri = join_endpoint_uri(endpoint.url(), &rel_uri);

        let connector = self
            .connector
            .as_ref()
            .map_err(|err| Box::new(SdkError::construction_failure(err.clone())))?;

        let max_attempts = self.retry_config.max_attempts().max(1);
        let base_backoff = self.retry_config.initial_backoff();
        let max_backoff = self.retry_config.max_backoff();
        let attempt_timeout = self
            .timeout_config
            .as_ref()
            .and_then(|tc| tc.operation_attempt_timeout())
            .unwrap_or(Duration::from_secs(30));
        let empty_cfg = ConfigBag::base();

        for attempt in 1..=max_attempts {
            let signed = build_signed_request(
                &method,
                &full_uri,
                &base_headers,
                &endpoint,
                &body_bytes,
                &creds,
                &signing_region,
                &signing_name,
                self.endpoint_rules == EndpointRules::S3Global,
            )
            .map_err(|err| Box::new(SdkError::construction_failure(err)))?;

            let call_fut = connector.call(signed);
            let call_result = match tokio::time::timeout(attempt_timeout, call_fut).await {
                Ok(res) => res,
                Err(_) => {
                    Err(ConnectorError::timeout(BoxError::from("AWS operation attempt timed out")))
                }
            };

            let raw_response = match call_result {
                Ok(resp) => resp,
                Err(conn_err) => {
                    if attempt < max_attempts && (conn_err.is_timeout() || conn_err.is_io()) {
                        sleep_backoff(attempt, base_backoff, max_backoff).await;
                        continue;
                    }
                    return Err(Box::new(SdkError::dispatch_failure(conn_err)));
                }
            };

            let response = match materialize_response(raw_response).await {
                Ok(resp) => resp,
                Err(err) => {
                    if attempt < max_attempts {
                        sleep_backoff(attempt, base_backoff, max_backoff).await;
                        continue;
                    }
                    return Err(Box::new(SdkError::dispatch_failure(ConnectorError::io(err))));
                }
            };

            let status = response.status().as_u16();

            if response.status().is_success() {
                return Ok(response);
            }

            let parsed_meta = parse_error(&response, &empty_cfg).map(|builder| {
                aws_types::request_id::apply_request_id(builder, response.headers()).build()
            });

            let retryable = match &parsed_meta {
                Ok(meta) => is_retryable_status(status) || is_retryable_aws_code(meta.code()),
                Err(_) => is_retryable_status(status),
            };
            if retryable && attempt < max_attempts {
                sleep_backoff(attempt, base_backoff, max_backoff).await;
                continue;
            }

            return match parsed_meta {
                Ok(metadata) => Err(Box::new(SdkError::service_error(
                    ServiceError { metadata, source: None },
                    response,
                ))),
                Err(err) => Err(Box::new(decode_sdk_error(response, err.as_ref()))),
            };
        }

        Err(Box::new(SdkError::construction_failure("AWS request exhausted retry attempts")))
    }
}

fn resolve_signing_scope(
    endpoint: &aws_smithy_types::endpoint::Endpoint,
    default_region: Option<&Region>,
    default_name: &str,
) -> (String, String) {
    let mut region =
        default_region.map(|r| r.as_ref().to_owned()).unwrap_or_else(|| "us-east-1".into());
    let mut name = default_name.to_owned();

    if let Some(SmithyDocument::Array(schemes)) = endpoint.properties().get("authSchemes") {
        for scheme in schemes {
            if let SmithyDocument::Object(map) = scheme
                && map.get("name").and_then(|v| v.as_string()) == Some("sigv4")
            {
                if let Some(r) = map.get("signingRegion").and_then(|v| v.as_string()) {
                    region = r.to_owned();
                }
                if let Some(n) = map.get("signingName").and_then(|v| v.as_string()) {
                    name = n.to_owned();
                }
                break;
            }
        }
    }
    (region, name)
}

fn join_endpoint_uri(endpoint_url: &str, rel_uri: &str) -> String {
    let (ep_base, ep_query) = endpoint_url.split_once('?').unwrap_or((endpoint_url, ""));
    let (rel_path, rel_query) = rel_uri.split_once('?').unwrap_or((rel_uri, ""));

    let mut combined = String::with_capacity(endpoint_url.len() + rel_uri.len() + 1);
    if ep_base.ends_with('/') && rel_path.starts_with('/') {
        combined.push_str(&ep_base[..ep_base.len() - 1]);
    } else {
        combined.push_str(ep_base);
    }
    combined.push_str(rel_path);

    match (ep_query.is_empty(), rel_query.is_empty()) {
        (true, true) => {}
        (false, true) => {
            combined.push('?');
            combined.push_str(ep_query);
        }
        (true, false) => {
            combined.push('?');
            combined.push_str(rel_query);
        }
        (false, false) => {
            combined.push('?');
            combined.push_str(ep_query);
            combined.push('&');
            combined.push_str(rel_query);
        }
    }
    combined
}

#[allow(clippy::too_many_arguments)]
fn build_signed_request(
    method: &str,
    full_uri: &str,
    base_headers: &[(String, String)],
    endpoint: &aws_smithy_types::endpoint::Endpoint,
    body_bytes: &[u8],
    creds: &Credentials,
    signing_region: &str,
    signing_name: &str,
    s3_global: bool,
) -> Result<HttpRequest, BoxError> {
    let mut builder = http::Request::builder().method(method).uri(full_uri);
    let mut has_user_agent = false;
    for (k, v) in base_headers {
        if k.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    for (k, vals) in endpoint.headers() {
        for v in vals {
            builder = builder.header(k, v);
        }
    }
    if !has_user_agent {
        builder = builder.header(USER_AGENT, GLOBAL_USER_AGENT.as_str());
    }
    let mut req = builder.body(SdkBody::from(body_bytes.to_vec()))?;

    let signable_headers: Vec<(&str, &str)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.as_str(), vs)))
        .collect();
    let signed = kingfisher_scanner::validation::aws::sign_aws_v4_headers(
        method,
        full_uri,
        &signable_headers,
        body_bytes,
        creds,
        signing_region,
        signing_name,
        SystemTime::now(),
        s3_global,
    )?;
    for (name, value) in signed {
        req.headers_mut()
            .insert(HeaderName::from_bytes(name.as_bytes())?, HeaderValue::from_str(&value)?);
    }

    Ok(req.try_into()?)
}

const MAX_AWS_INVENTORY_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

async fn materialize_response(response: HttpResponse) -> Result<HttpResponse, BoxError> {
    if let Some(bytes) = response.body().bytes() {
        if bytes.len() > MAX_AWS_INVENTORY_RESPONSE_BYTES {
            return Err(BoxError::from(format!(
                "AWS inventory response body ({} bytes) exceeds {MAX_AWS_INVENTORY_RESPONSE_BYTES}-byte limit",
                bytes.len()
            )));
        }
        return Ok(response);
    }
    let status = response.status();
    let headers: Vec<(String, String)> =
        response.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
    let mut body = response.into_body();
    let mut buf = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if data.len() > MAX_AWS_INVENTORY_RESPONSE_BYTES.saturating_sub(buf.len()) {
                return Err(BoxError::from(format!(
                    "AWS inventory response body exceeds {MAX_AWS_INVENTORY_RESPONSE_BYTES}-byte limit"
                )));
            }
            buf.extend_from_slice(data);
        }
    }
    let mut out = HttpResponse::new(status, SdkBody::from(buf));
    for (k, v) in headers {
        out.headers_mut().append(k, v);
    }
    Ok(out)
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn is_retryable_aws_code(code: Option<&str>) -> bool {
    matches!(
        code,
        Some(
            "Throttling"
                | "ThrottlingException"
                | "ThrottledException"
                | "RequestThrottledException"
                | "TooManyRequestsException"
                | "ProvisionedThroughputExceededException"
                | "TransactionInProgressException"
                | "RequestLimitExceeded"
                | "BandwidthLimitExceeded"
                | "LimitExceededException"
                | "RequestThrottled"
                | "SlowDown"
                | "PriorRequestNotComplete"
                | "EC2ThrottledException"
                | "RequestTimeout"
                | "RequestTimeoutException"
                | "InternalError"
                | "ServiceUnavailable"
        )
    )
}

async fn sleep_backoff(attempt: u32, initial: Duration, max_backoff: Duration) {
    let shift = attempt.saturating_sub(1).min(6);
    let raw = initial.saturating_mul(1u32 << shift).min(max_backoff);
    // Cap backoff at 2s so throttled access-map probes stay responsive.
    let delay = raw.min(Duration::from_secs(2));
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

impl<Page, Request> Client<Page, Request>
where
    Page: Debug + Send + Sync + 'static,
    Request: Debug + Send + Sync + 'static,
{
    pub(super) fn new(config: &SdkConfig, operation: Operation<Page, Request>) -> Self {
        let _ = (operation.action, operation.sensitive_output);
        let inner = ClientCore::new(
            config,
            operation.service_id,
            operation.signing_name,
            operation.endpoint,
        );
        Self {
            inner,
            request: operation.request,
            parse_page: operation.parse_page,
            parse_error: operation.parse_error,
            operation: PhantomData,
        }
    }

    pub(super) async fn send(&self, request: Request) -> InventoryResult<Page> {
        let template =
            (self.request)(request).map_err(|err| Box::new(SdkError::construction_failure(err)))?;
        let response = self.inner.send_raw(template, self.parse_error).await?;
        let body = response.body().bytes().unwrap_or_default();
        (self.parse_page)(body).map_err(|err| Box::new(decode_sdk_error(response, err.as_ref())))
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

pub(super) fn query_request(
    action: &str,
    version: &str,
    cursor: &str,
    next_token: Option<String>,
) -> Result<HttpRequest, BoxError> {
    let mut body = String::new();
    let mut writer = QueryFormWriter::new(&mut body, action, version);
    if let Some(token) = next_token {
        writer.param(cursor, &token);
    }
    post(body, "application/x-www-form-urlencoded", None)
}

pub(super) fn aws_json_request(
    content_type: &'static str,
    target: &'static str,
    cursor: &'static str,
    token: Option<String>,
) -> Result<HttpRequest, BoxError> {
    let body = match token {
        Some(tok) => {
            let mut map = serde_json::Map::with_capacity(1);
            map.insert(cursor.to_owned(), serde_json::Value::String(tok));
            serde_json::to_string(&serde_json::Value::Object(map))?
        }
        None => "{}".to_owned(),
    };
    post(body, content_type, Some(target))
}

pub(super) fn post(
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
        QueryParamWriter::new(&mut uri).push_kv(cursor, &percent_encode_aws(&token));
    }
    rest_get(uri)
}

#[derive(Debug)]
struct JsonFieldDecodeError;

impl fmt::Display for JsonFieldDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid AWS JSON field")
    }
}

impl StdError for JsonFieldDecodeError {}

#[inline(never)]
pub(super) fn parse_aws_json_object(
    body: &[u8],
) -> Result<serde_json::Map<String, serde_json::Value>, BoxError> {
    let body = if body.is_empty() { b"{}" } else { body };
    match serde_json::from_slice::<serde_json::Value>(body)? {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err(Box::new(JsonFieldDecodeError)),
    }
}

#[inline(never)]
pub(super) fn aws_opt_string(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, BoxError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(Box::new(JsonFieldDecodeError)),
    }
}

#[inline(never)]
pub(super) fn aws_req_string(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<String, BoxError> {
    match obj.get(key) {
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        _ => Err(Box::new(JsonFieldDecodeError)),
    }
}

#[inline(never)]
pub(super) fn aws_opt_string_vec(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Vec<String>, BoxError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::String(s) => out.push(s.clone()),
                    _ => return Err(Box::new(JsonFieldDecodeError)),
                }
            }
            Ok(out)
        }
        _ => Err(Box::new(JsonFieldDecodeError)),
    }
}

#[inline(never)]
pub(super) fn aws_opt_object_vec<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Vec<&'a serde_json::Map<String, serde_json::Value>>, BoxError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::Object(map) => out.push(map),
                    _ => return Err(Box::new(JsonFieldDecodeError)),
                }
            }
            Ok(out)
        }
        _ => Err(Box::new(JsonFieldDecodeError)),
    }
}

#[inline(never)]
pub(super) fn aws_opt_object<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<&'a serde_json::Map<String, serde_json::Value>>, BoxError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Object(map)) => Ok(Some(map)),
        _ => Err(Box::new(JsonFieldDecodeError)),
    }
}

fn sanitize_error_code(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_suffix = trimmed.split(':').next().unwrap_or(trimmed);
    without_suffix.rsplit_once('#').map_or(without_suffix, |(_, code)| code)
}

fn parse_json_error_metadata(
    response: &HttpResponse,
    allow_query_error: bool,
) -> Result<ErrorMetadataBuilder, BoxError> {
    let mut code: Option<String> = None;
    let mut message: Option<String> = None;

    if allow_query_error
        && let Some(query_err) = response.headers().get("x-amzn-query-error")
        && let Some(c) = query_err.split(';').next()
        && !c.trim().is_empty()
    {
        code = Some(c.trim().to_owned());
    }

    if code.is_none()
        && let Some(header_err) = response.headers().get("x-amzn-errortype")
    {
        let sanitized = sanitize_error_code(header_err);
        if !sanitized.is_empty() {
            code = Some(sanitized.to_owned());
        }
    }

    let body = response.body().bytes().unwrap_or_default();
    if !body.is_empty() {
        let value: serde_json::Value = serde_json::from_slice(body)?;
        if let Some(obj) = value.as_object() {
            if code.is_none() {
                for key in ["__type", "code", "Code"] {
                    if let Some(raw) = obj.get(key).and_then(|v| v.as_str()) {
                        let sanitized = sanitize_error_code(raw);
                        if !sanitized.is_empty() {
                            code = Some(sanitized.to_owned());
                            break;
                        }
                    }
                }
            }
            for key in ["message", "Message", "errorMessage"] {
                if let Some(msg) = obj.get(key).and_then(|v| v.as_str()) {
                    message = Some(msg.to_owned());
                    break;
                }
            }
        }
    }

    let Some(code) = code else {
        return Err("AWS JSON response did not identify an error type".into());
    };
    let mut builder = ErrorMetadata::builder().code(code);
    if let Some(msg) = message {
        builder = builder.message(msg);
    }
    Ok(builder)
}

pub(super) fn json_1_0_error(
    response: &HttpResponse,
    _cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    parse_json_error_metadata(response, true)
}

pub(super) fn json_1_0_query_compatible_error(
    response: &HttpResponse,
    _cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    parse_json_error_metadata(response, true)
}

pub(super) fn json_1_1_error(
    response: &HttpResponse,
    _cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    parse_json_error_metadata(response, false)
}

pub(super) fn rest_json_error(
    response: &HttpResponse,
    _cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    parse_json_error_metadata(response, false)
}

pub(super) fn wrapped_xml_error(
    response: &HttpResponse,
    _cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    let mut document = Document::try_from(response.body().bytes().unwrap_or_default())?;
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

pub(super) fn s3_xml_error(
    response: &HttpResponse,
    cfg: &ConfigBag,
) -> Result<ErrorMetadataBuilder, BoxError> {
    let mut document = Document::try_from(response.body().bytes().unwrap_or_default())?;
    let mut root = document.root_element()?;
    if root.start_el().matches("Error") {
        let mut metadata = ErrorMetadata::builder();
        while let Some(mut field) = root.next_tag() {
            match field.start_el().local() {
                "Code" => metadata = metadata.code(try_data(&mut field)?),
                "Message" => metadata = metadata.message(try_data(&mut field)?),
                _ => {}
            }
        }
        return Ok(metadata);
    }
    wrapped_xml_error(response, cfg)
}

fn decode_sdk_error(
    response: HttpResponse,
    error: &(dyn StdError + 'static),
) -> SdkError<ServiceError, HttpResponse> {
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
    } else if error.is::<JsonFieldDecodeError>() {
        ("invalid JSON field", Some((1, 1)))
    } else if is_xml {
        ("invalid XML", None)
    } else {
        ("invalid response body", None)
    };
    let error = ResponseDecodeError { http_status: response.status().as_u16(), problem, location };

    // Preserve the Query adapters' unhandled service-error classification while
    // matching generated JSON clients' response-error handling for decode failures.
    if is_xml {
        SdkError::service_error(
            ServiceError { metadata: ErrorMetadata::default(), source: Some(error) },
            response,
        )
    } else {
        SdkError::response_error(error, response)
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
            .behavior_version(
                aws_smithy_runtime_api::client::behavior_version::BehaviorVersion::latest(),
            )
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

    #[test]
    fn xml_parser_rejects_deeply_nested_documents() {
        let mut xml = String::new();
        for _ in 0..200 {
            xml.push_str("<a>");
        }
        for _ in 0..200 {
            xml.push_str("</a>");
        }
        let err = Document::try_from(xml.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("depth"), "{err}");
    }
}
