//! Read-only Bedrock control-plane operations used by access-map inventory.

use aws_smithy_runtime_api::{box_error::BoxError, client::orchestrator::HttpRequest};
use aws_smithy_types::error::operation::BuildError;
use aws_types::SdkConfig;

use super::inventory::{
    self, EndpointRules, InventoryResult, Operation, QueryParamWriter, aws_opt_object,
    aws_opt_object_vec, aws_opt_string, aws_req_string, parse_aws_json_object, percent_encode_aws,
    rest_get, rest_json_error,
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
    parse_page: parse_catalog,
    parse_error: rest_json_error,
};

const LIST_INFERENCE_PROFILES: Operation<Profiles, ProfilesRequest> = Operation {
    service_id: "Bedrock",
    signing_name: "bedrock",
    action: "ListInferenceProfiles",
    endpoint: EndpointRules::Regional,
    sensitive_output: true,
    request: profiles_request,
    parse_page: parse_profiles,
    parse_error: rest_json_error,
};

const GET_FOUNDATION_MODEL_AVAILABILITY: Operation<Availability, String> = Operation {
    service_id: "Bedrock",
    signing_name: "bedrock",
    action: "GetFoundationModelAvailability",
    endpoint: EndpointRules::Regional,
    sensitive_output: false,
    request: availability_request,
    parse_page: parse_availability,
    parse_error: rest_json_error,
};

#[derive(Debug)]
struct ProfilesRequest {
    max_results: i32,
    next_token: Option<String>,
}

fn profiles_request(request: ProfilesRequest) -> std::result::Result<HttpRequest, BoxError> {
    let mut path = String::from("/inference-profiles");
    let mut query = QueryParamWriter::new(&mut path);
    query.push_kv("maxResults", &request.max_results.to_string());
    if let Some(token) = request.next_token {
        query.push_kv("nextToken", &percent_encode_aws(&token));
    }
    rest_get(path)
}

fn availability_request(model_id: String) -> std::result::Result<HttpRequest, BoxError> {
    if model_id.is_empty() {
        return Err(BuildError::missing_field("model_id", "cannot be empty or unset").into());
    }
    let model_id = percent_encode_aws(&model_id);
    rest_get(format!("/foundation-model-availability/{model_id}"))
}

#[derive(Debug)]
pub(super) struct Catalog {
    model_summaries: Vec<ModelSummary>,
}

impl Catalog {
    pub(super) fn model_summaries(&self) -> impl ExactSizeIterator<Item = &ModelSummary> {
        self.model_summaries.iter()
    }
}

#[derive(Debug)]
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

#[derive(Debug)]
pub(super) struct Profiles {
    inference_profile_summaries: Vec<ProfileSummary>,
    next_token: Option<String>,
}

impl Profiles {
    pub(super) fn inference_profile_summaries(
        &self,
    ) -> impl ExactSizeIterator<Item = &ProfileSummary> {
        self.inference_profile_summaries.iter()
    }

    pub(super) fn next_token(&self) -> Option<&str> {
        self.next_token.as_deref()
    }
}

#[derive(Debug)]
pub(super) struct ProfileSummary {
    inference_profile_arn: Option<String>,
    models: Vec<ProfileModel>,
    status: String,
}

impl ProfileSummary {
    pub(super) fn inference_profile_arn(&self) -> Option<&str> {
        self.inference_profile_arn.as_deref().filter(|arn| !arn.trim().is_empty())
    }

    pub(super) fn models(&self) -> impl ExactSizeIterator<Item = &ProfileModel> {
        self.models.iter()
    }

    pub(super) fn status(&self) -> &str {
        &self.status
    }
}

#[derive(Debug)]
pub(super) struct ProfileModel {
    model_arn: Option<String>,
}

impl ProfileModel {
    pub(super) fn model_arn(&self) -> Option<&str> {
        self.model_arn.as_deref()
    }
}

#[derive(Debug)]
pub(super) struct Availability {
    authorization_status: String,
    entitlement_availability: String,
    region_availability: String,
    agreement_availability: Option<Agreement>,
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
        self.agreement_availability.as_ref()
    }
}

#[derive(Debug)]
pub(super) struct Agreement {
    status: String,
}

impl Agreement {
    pub(super) fn status(&self) -> &str {
        &self.status
    }
}

fn parse_catalog(body: &[u8]) -> Result<Catalog, BoxError> {
    let obj = parse_aws_json_object(body)?;
    let mut model_summaries = Vec::new();
    for item in aws_opt_object_vec(&obj, "modelSummaries")? {
        model_summaries.push(ModelSummary {
            model_id: aws_opt_string(item, "modelId")?,
            model_arn: aws_opt_string(item, "modelArn")?,
        });
    }
    Ok(Catalog { model_summaries })
}

fn parse_profiles(body: &[u8]) -> Result<Profiles, BoxError> {
    let obj = parse_aws_json_object(body)?;
    let mut inference_profile_summaries = Vec::new();
    for item in aws_opt_object_vec(&obj, "inferenceProfileSummaries")? {
        let inference_profile_arn = aws_opt_string(item, "inferenceProfileArn")?;
        let status = aws_req_string(item, "status")?;
        let _ = aws_opt_string(item, "inferenceProfileName")?;
        let _ = aws_opt_string(item, "inferenceProfileId")?;
        let _ = aws_req_string(item, "type")?;
        let mut models = Vec::new();
        for model in aws_opt_object_vec(item, "models")? {
            models.push(ProfileModel { model_arn: aws_opt_string(model, "modelArn")? });
        }
        inference_profile_summaries.push(ProfileSummary { inference_profile_arn, models, status });
    }
    Ok(Profiles { inference_profile_summaries, next_token: aws_opt_string(&obj, "nextToken")? })
}

fn parse_availability(body: &[u8]) -> Result<Availability, BoxError> {
    let obj = parse_aws_json_object(body)?;
    let authorization_status = aws_req_string(&obj, "authorizationStatus")?;
    let entitlement_availability = aws_req_string(&obj, "entitlementAvailability")?;
    let region_availability = aws_req_string(&obj, "regionAvailability")?;
    let _ = aws_opt_string(&obj, "modelId")?;
    let agreement_availability = match aws_opt_object(&obj, "agreementAvailability")? {
        Some(agree) => Some(Agreement { status: aws_req_string(agree, "status")? }),
        None => None,
    };
    Ok(Availability {
        authorization_status,
        entitlement_availability,
        region_availability,
        agreement_availability,
    })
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
        let catalog = parse_catalog(b"").unwrap();
        assert_eq!(catalog.model_summaries().len(), 0);

        let catalog = parse_catalog(
            br#"{"modelSummaries":[{"modelId":"first"},{"modelId":null,"modelArn":"arn:second"}]}"#,
        )
        .unwrap();
        let models = catalog.model_summaries().collect::<Vec<_>>();
        assert_eq!((models[0].model_id(), models[0].model_arn()), (Some("first"), None));
        assert_eq!((models[1].model_id(), models[1].model_arn()), (None, Some("arn:second")));

        let profiles = parse_profiles(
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

        let availability = parse_availability(
            br#"{"authorizationStatus":"AUTHORIZED","entitlementAvailability":"AVAILABLE","regionAvailability":"AVAILABLE"}"#,
        )
        .unwrap();
        assert_eq!(availability.authorization_status(), "AUTHORIZED");
        assert!(availability.agreement_availability().is_none());
    }

    #[test]
    fn bedrock_rejects_invalid_shapes_and_retains_unknown_status_values() {
        assert!(parse_catalog(b"[]").is_err());
        assert!(parse_catalog(br#"{"modelSummaries":[["id","arn"]]}"#).is_err());
        assert!(parse_catalog(br#"{"modelSummaries":[null]}"#).is_err());
        assert!(
            parse_profiles(
                br#"{"inferenceProfileSummaries":[{"inferenceProfileArn":"arn","models":[],"type":"SYSTEM_DEFINED"}]}"#
            )
            .is_err()
        );
        assert!(
            parse_availability(
                br#"{"authorizationStatus":"AUTHORIZED","entitlementAvailability":"AVAILABLE"}"#
            )
            .is_err()
        );
        let availability = parse_availability(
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
