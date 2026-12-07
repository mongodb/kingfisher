//! Read-only Bedrock control-plane operations used by access-map inventory.

use aws_smithy_http::{
    label::{self, EncodingStrategy},
    query::{Writer, fmt_string},
};
use aws_smithy_runtime_api::{box_error::BoxError, client::orchestrator::HttpRequest};
use aws_smithy_types::error::operation::BuildError;
use aws_types::SdkConfig;
use serde::{Deserialize, Deserializer};

use super::inventory::{
    self, EndpointRules, InventoryResult, JsonObject, Operation, parse_json_object, rest_get,
    rest_json_error,
};

pub(super) struct Client {
    catalog: inventory::Client<Catalog, ()>,
    profiles: inventory::Client<Profiles, ProfilesRequest>,
    availability: inventory::Client<Availability, String>,
}

impl Client {
    pub(super) fn new(config: &SdkConfig) -> Self {
        Self {
            catalog: inventory::Client::new(config, LIST_FOUNDATION_MODELS),
            profiles: inventory::Client::new(config, LIST_INFERENCE_PROFILES),
            availability: inventory::Client::new(config, GET_FOUNDATION_MODEL_AVAILABILITY),
        }
    }

    pub(super) async fn list_foundation_models(&self) -> InventoryResult<Catalog> {
        self.catalog.send(()).await
    }

    pub(super) async fn list_inference_profiles(
        &self,
        max_results: i32,
        next_token: Option<String>,
    ) -> InventoryResult<Profiles> {
        self.profiles.send(ProfilesRequest { max_results, next_token }).await
    }

    pub(super) async fn get_foundation_model_availability(
        &self,
        model_id: String,
    ) -> InventoryResult<Availability> {
        self.availability.send(model_id).await
    }
}

const LIST_FOUNDATION_MODELS: Operation<Catalog, ()> = Operation {
    service_id: "Bedrock",
    signing_name: "bedrock",
    action: "ListFoundationModels",
    endpoint: EndpointRules::Regional,
    sensitive_output: false,
    request: |()| rest_get("/foundation-models".into()),
    parse_page: parse_json_object,
    parse_error: rest_json_error,
};

const LIST_INFERENCE_PROFILES: Operation<Profiles, ProfilesRequest> = Operation {
    service_id: "Bedrock",
    signing_name: "bedrock",
    action: "ListInferenceProfiles",
    endpoint: EndpointRules::Regional,
    sensitive_output: true,
    request: profiles_request,
    parse_page: parse_json_object,
    parse_error: rest_json_error,
};

const GET_FOUNDATION_MODEL_AVAILABILITY: Operation<Availability, String> = Operation {
    service_id: "Bedrock",
    signing_name: "bedrock",
    action: "GetFoundationModelAvailability",
    endpoint: EndpointRules::Regional,
    sensitive_output: false,
    request: availability_request,
    parse_page: parse_json_object,
    parse_error: rest_json_error,
};

#[derive(Debug)]
struct ProfilesRequest {
    max_results: i32,
    next_token: Option<String>,
}

fn profiles_request(request: ProfilesRequest) -> std::result::Result<HttpRequest, BoxError> {
    let mut path = String::from("/inference-profiles");
    let mut query = Writer::new(&mut path);
    query.push_kv("maxResults", &request.max_results.to_string());
    if let Some(token) = request.next_token {
        query.push_kv("nextToken", &fmt_string(token));
    }
    rest_get(path)
}

fn availability_request(model_id: String) -> std::result::Result<HttpRequest, BoxError> {
    if model_id.is_empty() {
        return Err(BuildError::missing_field("model_id", "cannot be empty or unset").into());
    }
    let model_id = label::fmt_string(model_id, EncodingStrategy::Default);
    rest_get(format!("/foundation-model-availability/{model_id}"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Catalog {
    model_summaries: Option<Vec<JsonObject<ModelSummary>>>,
}

impl Catalog {
    pub(super) fn model_summaries(&self) -> impl ExactSizeIterator<Item = &ModelSummary> {
        self.model_summaries.as_deref().unwrap_or_default().iter().map(|object| &object.0)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ModelSummary {
    model_id: Option<String>,
    model_arn: Option<String>,
}

impl ModelSummary {
    pub(super) fn model_id(&self) -> Option<&str> {
        self.model_id.as_deref().filter(|id| !id.trim().is_empty())
    }

    pub(super) fn model_arn(&self) -> Option<&str> {
        self.model_arn.as_deref().filter(|arn| !arn.trim().is_empty())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Profiles {
    inference_profile_summaries: Option<Vec<JsonObject<ProfileSummary>>>,
    next_token: Option<String>,
}

impl Profiles {
    pub(super) fn inference_profile_summaries(
        &self,
    ) -> impl ExactSizeIterator<Item = &ProfileSummary> {
        self.inference_profile_summaries
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|object| &object.0)
    }

    pub(super) fn next_token(&self) -> Option<&str> {
        self.next_token.as_deref()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProfileSummary {
    inference_profile_arn: Option<String>,
    models: Option<Vec<JsonObject<ProfileModel>>>,
    status: String,
    #[serde(
        rename = "inferenceProfileName",
        default,
        deserialize_with = "discard_optional_string"
    )]
    _name: (),
    #[serde(rename = "inferenceProfileId", default, deserialize_with = "discard_optional_string")]
    _id: (),
    #[serde(rename = "type", deserialize_with = "discard_required_string")]
    _profile_type: (),
}

impl ProfileSummary {
    pub(super) fn inference_profile_arn(&self) -> Option<&str> {
        self.inference_profile_arn.as_deref().filter(|arn| !arn.trim().is_empty())
    }

    pub(super) fn models(&self) -> impl ExactSizeIterator<Item = &ProfileModel> {
        self.models.as_deref().unwrap_or_default().iter().map(|object| &object.0)
    }

    pub(super) fn status(&self) -> &str {
        &self.status
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProfileModel {
    model_arn: Option<String>,
}

impl ProfileModel {
    pub(super) fn model_arn(&self) -> Option<&str> {
        self.model_arn.as_deref()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Availability {
    authorization_status: String,
    entitlement_availability: String,
    region_availability: String,
    agreement_availability: Option<JsonObject<Agreement>>,
    #[serde(rename = "modelId", default, deserialize_with = "discard_optional_string")]
    _model_id: (),
}

impl Availability {
    pub(super) fn authorization_status(&self) -> &str {
        &self.authorization_status
    }

    pub(super) fn entitlement_availability(&self) -> &str {
        &self.entitlement_availability
    }

    pub(super) fn region_availability(&self) -> &str {
        &self.region_availability
    }

    pub(super) fn agreement_availability(&self) -> Option<&Agreement> {
        self.agreement_availability.as_ref().map(|object| &object.0)
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct Agreement {
    status: String,
}

impl Agreement {
    pub(super) fn status(&self) -> &str {
        &self.status
    }
}

// Validate the types of unreported fields without retaining their values.
fn discard_optional_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<(), D::Error> {
    Option::<String>::deserialize(deserializer).map(drop)
}

fn discard_required_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<(), D::Error> {
    String::deserialize(deserializer).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bedrock_only_builds_control_plane_get_requests() {
        let catalog = (LIST_FOUNDATION_MODELS.request)(()).unwrap();
        assert_eq!(catalog.method(), "GET");
        assert_eq!(catalog.uri(), "/foundation-models");
        assert_eq!(catalog.body().bytes().unwrap(), b"");
        assert!(catalog.headers().get("content-type").is_none());

        let profiles = profiles_request(ProfilesRequest {
            max_results: 20,
            next_token: Some("next + page".into()),
        })
        .unwrap();
        assert_eq!(profiles.method(), "GET");
        assert_eq!(profiles.uri(), "/inference-profiles?maxResults=20&nextToken=next%20%2B%20page");

        let availability = availability_request("provider/name:1".into()).unwrap();
        assert_eq!(availability.method(), "GET");
        assert_eq!(availability.uri(), "/foundation-model-availability/provider%2Fname%3A1");
        assert!(availability_request(String::new()).is_err());
    }

    #[test]
    fn bedrock_accepts_absent_and_null_sdk_fields() {
        let catalog: Catalog = parse_json_object(b"").unwrap();
        assert_eq!(catalog.model_summaries().len(), 0);

        let catalog: Catalog = parse_json_object(
            br#"{"modelSummaries":[{"modelId":"first"},{"modelId":null,"modelArn":"arn:second"}]}"#,
        )
        .unwrap();
        let models = catalog.model_summaries().collect::<Vec<_>>();
        assert_eq!((models[0].model_id(), models[0].model_arn()), (Some("first"), None));
        assert_eq!((models[1].model_id(), models[1].model_arn()), (None, Some("arn:second")));

        let profiles: Profiles = parse_json_object(
            br#"{
                "inferenceProfileSummaries": [
                    {"status":"ACTIVE","type":"SYSTEM_DEFINED","inferenceProfileName":null,"models":null},
                    {"status":"ACTIVE","type":"SYSTEM_DEFINED","inferenceProfileArn":"arn:profile"}
                ],
                "nextToken":"next"
            }"#,
        )
        .unwrap();
        assert_eq!(profiles.next_token(), Some("next"));
        let summaries = profiles.inference_profile_summaries().collect::<Vec<_>>();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].inference_profile_arn(), None);
        assert_eq!(summaries[0].models().len(), 0);
        assert_eq!(summaries[1].inference_profile_arn(), Some("arn:profile"));
        assert_eq!(summaries[1].models().len(), 0);

        let availability: Availability = parse_json_object(
            br#"{"authorizationStatus":"AUTHORIZED","entitlementAvailability":"AVAILABLE","regionAvailability":"AVAILABLE"}"#,
        )
        .unwrap();
        assert_eq!(availability.authorization_status(), "AUTHORIZED");
        assert!(availability.agreement_availability().is_none());
    }

    #[test]
    fn bedrock_rejects_invalid_shapes_and_retains_unknown_status_values() {
        assert!(parse_json_object::<Catalog>(b"[]").is_err());
        assert!(parse_json_object::<Catalog>(br#"{"modelSummaries":[["id","arn"]]}"#).is_err());
        assert!(parse_json_object::<Catalog>(br#"{"modelSummaries":[null]}"#).is_err());
        assert!(
            parse_json_object::<Profiles>(
                br#"{"inferenceProfileSummaries":[{"inferenceProfileArn":"arn","models":[],"type":"SYSTEM_DEFINED"}]}"#
            )
            .is_err()
        );
        assert!(
            parse_json_object::<Availability>(
                br#"{"authorizationStatus":"AUTHORIZED","entitlementAvailability":"AVAILABLE"}"#
            )
            .is_err()
        );
        let availability: Availability = parse_json_object(
            br#"{
                "modelId":"id",
                "authorizationStatus":"FUTURE_STATUS",
                "entitlementAvailability":"AVAILABLE",
                "regionAvailability":"AVAILABLE",
                "agreementAvailability":{"status":"AVAILABLE","errorMessage":"ignored"}
            }"#,
        )
        .unwrap();
        assert_eq!(availability.authorization_status(), "FUTURE_STATUS");
        assert_eq!(availability.agreement_availability().unwrap().status(), "AVAILABLE");
    }
}
