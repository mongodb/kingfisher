use std::{collections::HashMap, sync::LazyLock};

use aws_smithy_runtime_api::client::endpoint::{
    EndpointFuture, EndpointResolverParams, ResolveEndpoint, error::ResolveEndpointError,
};
use aws_smithy_types::endpoint::Endpoint;
use aws_types::{SdkConfig, service_config::ServiceConfigKey};
use regex::Regex;

#[derive(Debug)]
pub(super) struct InventoryEndpoint(Result<Endpoint, String>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum EndpointRules {
    Regional,
    GovCloudFips,
    Sns,
    SecretsManager,
    Ecr,
    DynamoDb,
    IamGlobal,
    S3Global,
}

impl InventoryEndpoint {
    pub(super) fn new(
        config: &SdkConfig,
        service_id: &str,
        service_name: &str,
        rules: EndpointRules,
    ) -> Self {
        Self(
            resolve(config, service_id, service_name, rules)
                .map(|url| Endpoint::builder().url(url).build()),
        )
    }
}

impl ResolveEndpoint for InventoryEndpoint {
    fn resolve_endpoint<'a>(&'a self, _params: &'a EndpointResolverParams) -> EndpointFuture<'a> {
        EndpointFuture::ready(
            self.0.clone().map_err(|err| ResolveEndpointError::message(err).into()),
        )
    }
}

pub(super) fn endpoint_override(config: &SdkConfig, service_id: &str) -> Option<String> {
    // The service-specific profile/env value only takes precedence over a non-programmatic global URL.
    if !config.get_origin("endpoint_url").is_client_config()
        && let Some(service_config) = config.service_config()
    {
        let key = ServiceConfigKey::builder()
            .service_id(service_id)
            .env("AWS_ENDPOINT_URL")
            .profile("endpoint_url")
            .build()
            .expect("service config key fields are set");
        if let Some(endpoint) = service_config.load_config(key) {
            return Some(endpoint);
        }
    }
    config.endpoint_url().map(str::to_owned)
}

pub(super) fn validated_region(config: &SdkConfig) -> Result<Option<&str>, String> {
    let region = config.region().map(|region| region.as_ref());
    // The SDK validates a supplied region before applying any endpoint override.
    if region.is_some_and(|value| !value.split('.').all(valid_host_label)) {
        return Err("invalid value for field: `region` - must be a valid host label".into());
    }
    Ok(region)
}

pub(super) fn valid_host_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn resolve(
    config: &SdkConfig,
    service_id: &str,
    service_name: &str,
    rules: EndpointRules,
) -> Result<String, String> {
    let region = validated_region(config)?;
    let use_fips = config.use_fips().unwrap_or_default();
    let use_dual_stack = config.use_dual_stack().unwrap_or_default();
    if let Some(endpoint) = endpoint_override(config, service_id) {
        if use_fips {
            return Err("Invalid Configuration: FIPS and custom endpoint are not supported".into());
        }
        if use_dual_stack {
            return Err(
                "Invalid Configuration: Dualstack and custom endpoint are not supported".into()
            );
        }
        return Ok(endpoint);
    }

    let missing_region = "Invalid Configuration: Missing Region";
    let region = match rules {
        EndpointRules::IamGlobal => region.unwrap_or("us-east-1"),
        _ => region.ok_or(missing_region)?,
    };
    let partition = partition(region)?;
    if rules == EndpointRules::IamGlobal {
        return resolve_iam_global(&partition, region, use_fips, use_dual_stack);
    }
    if rules == EndpointRules::S3Global {
        partition.check_capabilities(use_fips, use_dual_stack)?;
        let host = match (use_fips, use_dual_stack) {
            (false, false) if region == "us-east-1" && partition.name == "aws" => {
                "s3.amazonaws.com".to_owned()
            }
            (false, false) => format!("s3.{region}.{}", partition.dns_suffix),
            (true, false) => format!("s3-fips.{region}.{}", partition.dns_suffix),
            (false, true) => format!("s3.dualstack.{region}.{}", partition.dns_suffix),
            (true, true) => format!("s3-fips.dualstack.{region}.{}", partition.dns_suffix),
        };
        return Ok(format!("https://{host}"));
    }
    let standard_ecr_partition = rules == EndpointRules::Ecr
        && matches!(
            partition.name,
            "aws"
                | "aws-cn"
                | "aws-us-gov"
                | "aws-iso"
                | "aws-iso-b"
                | "aws-iso-e"
                | "aws-iso-f"
                | "aws-eusc"
        );
    if !standard_ecr_partition {
        partition.check_capabilities(use_fips, use_dual_stack)?;
    }

    let govcloud_fips = use_fips
        && !use_dual_stack
        && match rules {
            EndpointRules::GovCloudFips => partition.name == "aws-us-gov",
            EndpointRules::Sns => matches!(region, "us-gov-east-1" | "us-gov-west-1"),
            _ => false,
        };
    let fips = if use_fips && !govcloud_fips { "-fips" } else { "" };
    let prefix = if rules == EndpointRules::Ecr && (!standard_ecr_partition || !use_dual_stack) {
        "api."
    } else {
        ""
    };
    let suffix = match (rules, use_dual_stack, use_fips, partition.name) {
        _ if govcloud_fips => "amazonaws.com",
        (EndpointRules::SecretsManager, true, _, "aws" | "aws-us-gov") => "amazonaws.com",
        (EndpointRules::SecretsManager, true, false, "aws-cn") => "amazonaws.com.cn",
        (_, true, _, _) => partition.dual_stack_dns_suffix,
        _ => partition.dns_suffix,
    };
    Ok(format!("https://{prefix}{service_name}{fips}.{region}.{suffix}"))
}

pub(super) fn iam_signing_region(config: &SdkConfig) -> Option<aws_types::region::Region> {
    if endpoint_override(config, "IAM").is_some() {
        return config.region().cloned();
    }
    let region = config.region().map(|r| r.as_ref()).unwrap_or("us-east-1");
    let partition_name = partition(region).map(|p| p.name).unwrap_or("aws");
    let signing = match partition_name {
        "aws" => "us-east-1",
        "aws-cn" => "cn-north-1",
        "aws-us-gov" => "us-gov-west-1",
        "aws-eusc" => "eusc-de-east-1",
        "aws-iso" => "us-iso-east-1",
        "aws-iso-b" => "us-isob-east-1",
        "aws-iso-e" => "eu-isoe-west-1",
        "aws-iso-f" => "us-isof-south-1",
        _ => region,
    };
    Some(aws_types::region::Region::new(signing.to_owned()))
}

fn resolve_iam_global(
    partition: &PartitionEndpoint<'_>,
    region: &str,
    use_fips: bool,
    use_dual_stack: bool,
) -> Result<String, String> {
    partition.check_capabilities(use_fips, use_dual_stack)?;
    let url = match (partition.name, use_fips, use_dual_stack) {
        ("aws", false, false) => "https://iam.amazonaws.com".into(),
        ("aws", true, false) => "https://iam-fips.amazonaws.com".into(),
        ("aws", false, true) => "https://iam.global.api.aws".into(),
        ("aws", true, true) => "https://iam-fips.global.api.aws".into(),
        ("aws-cn", false, false) => "https://iam.cn-north-1.amazonaws.com.cn".into(),
        ("aws-cn", false, true) => "https://iam.cn-north-1.api.amazonwebservices.com.cn".into(),
        ("aws-us-gov", false, false) => "https://iam.us-gov.amazonaws.com".into(),
        ("aws-us-gov", true, false) => "https://iam-fips.us-gov.amazonaws.com".into(),
        ("aws-us-gov", false, true) => "https://iam.us-gov.api.aws".into(),
        ("aws-us-gov", true, true) => "https://iam-fips.us-gov.api.aws".into(),
        ("aws-eusc", false, false) => "https://iam.eusc-de-east-1.amazonaws.eu".into(),
        ("aws-eusc", true, false) => "https://iam-fips.eusc-de-east-1.amazonaws.eu".into(),
        ("aws-iso", false, false) => "https://iam.us-iso-east-1.c2s.ic.gov".into(),
        ("aws-iso-b", false, false) => "https://iam.us-isob-east-1.sc2s.sgov.gov".into(),
        ("aws-iso-e", false, false) => "https://iam.eu-isoe-west-1.cloud.adc-e.uk".into(),
        ("aws-iso-f", false, false) => "https://iam.us-isof-south-1.csp.hci.ic.gov".into(),
        (_, true, _) => format!("https://iam-fips.{region}.{}", partition.dns_suffix),
        (_, false, true) => format!("https://iam.{region}.{}", partition.dual_stack_dns_suffix),
        (_, false, false) => format!("https://iam.{region}.{}", partition.dns_suffix),
    };
    Ok(url)
}

pub(super) fn partition(region: &str) -> Result<PartitionEndpoint<'static>, String> {
    PARTITIONS
        .as_ref()
        .map_err(Clone::clone)?
        .resolve(region)
        .ok_or_else(|| "Invalid Configuration: Missing Region".into())
}

// partitions.json is the AWS SDK for Rust EC2 1.279.0 partition data from
// src/endpoint_lib.rs, reformatted as JSON. Copyright Amazon.com, Inc. or its
// affiliates. SPDX-License-Identifier: Apache-2.0.
static PARTITIONS: LazyLock<Result<Partitions, String>> = LazyLock::new(|| {
    let parse = |data: &[u8]| -> Result<Partitions, String> {
        let root: serde_json::Value = serde_json::from_slice(data)
            .map_err(|err| format!("invalid Smithy partition data: {err}"))?;
        parse_partitions(&root).ok_or_else(|| "invalid Smithy partition data".to_owned())
    };
    match std::env::var("SMITHY_CLIENT_SDK_CUSTOM_PARTITION") {
        Ok(path) => {
            let contents = std::fs::read(path)
                .map_err(|err| format!("could not read the Smithy partition file: {err}"))?;
            parse(&contents)
        }
        Err(_) => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(
                include_bytes!(concat!(env!("OUT_DIR"), "/partitions.json.gz")).as_slice(),
            )
            .read_to_end(&mut decoded)
            .map_err(|err| format!("failed to decompress Smithy partition data: {err}"))?;
            parse(&decoded)
        }
    }
});

struct Partitions {
    partitions: Vec<Partition>,
}

fn parse_partitions(root: &serde_json::Value) -> Option<Partitions> {
    let arr = root.get("partitions")?.as_array()?;
    let mut partitions = Vec::with_capacity(arr.len());
    for p in arr {
        let id = p.get("id")?.as_str()?.to_owned();
        let region_regex = Regex::new(p.get("regionRegex")?.as_str()?).ok()?;
        let mut regions = HashMap::new();
        if let Some(map) = p.get("regions").and_then(serde_json::Value::as_object) {
            for (k, v) in map {
                regions.insert(
                    k.clone(),
                    RegionOverride {
                        name: v.get("name").and_then(serde_json::Value::as_str).map(str::to_owned),
                        dns_suffix: v
                            .get("dnsSuffix")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                        dual_stack_dns_suffix: v
                            .get("dualStackDnsSuffix")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                        supports_fips: v.get("supportsFIPS").and_then(serde_json::Value::as_bool),
                        supports_dual_stack: v
                            .get("supportsDualStack")
                            .and_then(serde_json::Value::as_bool),
                    },
                );
            }
        }
        let out = p.get("outputs")?;
        let outputs = PartitionOutputs {
            name: out.get("name")?.as_str()?.to_owned(),
            dns_suffix: out.get("dnsSuffix")?.as_str()?.to_owned(),
            dual_stack_dns_suffix: out.get("dualStackDnsSuffix")?.as_str()?.to_owned(),
            supports_fips: out.get("supportsFIPS")?.as_bool()?,
            supports_dual_stack: out.get("supportsDualStack")?.as_bool()?,
        };
        partitions.push(Partition { id, region_regex, regions, outputs });
    }
    Some(Partitions { partitions })
}

impl Partitions {
    fn resolve(&self, region: &str) -> Option<PartitionEndpoint<'_>> {
        for partition in &self.partitions {
            if let Some(region) = partition.regions.get(region) {
                return Some(partition.endpoint(Some(region)));
            }
        }
        self.partitions
            .iter()
            .find(|partition| partition.region_regex.is_match(region))
            .or_else(|| self.partitions.iter().find(|partition| partition.id == "aws"))
            .map(|partition| partition.endpoint(None))
    }
}

struct Partition {
    id: String,
    region_regex: Regex,
    regions: HashMap<String, RegionOverride>,
    outputs: PartitionOutputs,
}

struct PartitionOutputs {
    name: String,
    dns_suffix: String,
    dual_stack_dns_suffix: String,
    supports_fips: bool,
    supports_dual_stack: bool,
}

struct RegionOverride {
    name: Option<String>,
    dns_suffix: Option<String>,
    dual_stack_dns_suffix: Option<String>,
    supports_fips: Option<bool>,
    supports_dual_stack: Option<bool>,
}

pub(super) struct PartitionEndpoint<'a> {
    pub(super) name: &'a str,
    pub(super) dns_suffix: &'a str,
    pub(super) dual_stack_dns_suffix: &'a str,
    pub(super) supports_fips: bool,
    pub(super) supports_dual_stack: bool,
}

impl PartitionEndpoint<'_> {
    fn check_capabilities(&self, fips: bool, dual_stack: bool) -> Result<(), String> {
        if fips && dual_stack && !(self.supports_fips && self.supports_dual_stack) {
            return Err(
                "FIPS and DualStack are enabled, but this partition does not support one or both"
                    .into(),
            );
        }
        if fips && !self.supports_fips {
            return Err("FIPS is enabled but this partition does not support FIPS".into());
        }
        if dual_stack && !self.supports_dual_stack {
            return Err("DualStack is enabled but this partition does not support DualStack".into());
        }
        Ok(())
    }
}

impl Partition {
    fn endpoint<'a>(&'a self, region: Option<&'a RegionOverride>) -> PartitionEndpoint<'a> {
        PartitionEndpoint {
            name: region.and_then(|r| r.name.as_deref()).unwrap_or(&self.outputs.name),
            dns_suffix: region
                .and_then(|r| r.dns_suffix.as_deref())
                .unwrap_or(&self.outputs.dns_suffix),
            dual_stack_dns_suffix: region
                .and_then(|r| r.dual_stack_dns_suffix.as_deref())
                .unwrap_or(&self.outputs.dual_stack_dns_suffix),
            supports_fips: region
                .and_then(|r| r.supports_fips)
                .unwrap_or(self.outputs.supports_fips),
            supports_dual_stack: region
                .and_then(|r| r.supports_dual_stack)
                .unwrap_or(self.outputs.supports_dual_stack),
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_types::{origin::Origin, region::Region, service_config::LoadServiceConfig};

    use super::*;

    #[test]
    fn partition_and_fips_endpoint_rules_match_ec2_and_rds() {
        for (region, fips, dual_stack, endpoint) in [
            ("us-east-1", false, false, "https://ec2.us-east-1.amazonaws.com"),
            ("us-gov-east-1", true, false, "https://ec2.us-gov-east-1.amazonaws.com"),
            ("us-gov-east-1", true, true, "https://ec2-fips.us-gov-east-1.api.aws"),
            ("cn-north-1", false, true, "https://ec2.cn-north-1.api.amazonwebservices.com.cn"),
            ("us-iso-east-1", false, false, "https://ec2.us-iso-east-1.c2s.ic.gov"),
            ("eusc-de-east-1", false, false, "https://ec2.eusc-de-east-1.amazonaws.eu"),
        ] {
            let config = SdkConfig::builder()
                .region(Region::new(region))
                .use_fips(fips)
                .use_dual_stack(dual_stack)
                .build();
            assert_eq!(
                resolve(&config, "EC2", "ec2", EndpointRules::GovCloudFips).unwrap(),
                endpoint
            );
            assert_eq!(
                resolve(&config, "RDS", "rds", EndpointRules::GovCloudFips).unwrap(),
                endpoint.replace("ec2", "rds")
            );
        }
        assert!(
            resolve(&SdkConfig::builder().build(), "EC2", "ec2", EndpointRules::GovCloudFips)
                .unwrap_err()
                .contains("Missing Region")
        );
    }

    #[test]
    fn region_validation_precedes_endpoint_selection() {
        for region in
            ["", "-us-east-1", "us..east-1", "us-east-1.", "us-east-1/escape", "us-east-1@host"]
        {
            let config = SdkConfig::builder().region(Region::new(region)).build();
            let override_config =
                config.to_builder().endpoint_url("https://fixture.invalid").build();
            for config in [&config, &override_config] {
                assert!(
                    resolve(config, "Lambda", "lambda", EndpointRules::Regional)
                        .unwrap_err()
                        .contains("region` - must be a valid host label"),
                    "{region:?}"
                );
            }
        }

        let long = "a".repeat(64);
        let config = SdkConfig::builder().region(Region::new(long)).build();
        assert!(validated_region(&config).is_err());
        let region = "A1-.".to_owned() + &"a".repeat(63);
        let config = SdkConfig::builder().region(Region::new(region.clone())).build();
        assert_eq!(validated_region(&config).unwrap(), Some(region.as_str()));
    }

    #[test]
    fn service_specific_fips_and_dual_stack_rules_match_the_sdk() {
        use EndpointRules::{Ecr, Regional, SecretsManager, Sns};
        for (service, name, rules, region, fips, dual_stack, expected) in [
            (
                "SNS",
                "sns",
                Sns,
                "us-gov-east-1",
                true,
                false,
                "https://sns.us-gov-east-1.amazonaws.com",
            ),
            (
                "SNS",
                "sns",
                Sns,
                "us-gov-east-1",
                true,
                true,
                "https://sns-fips.us-gov-east-1.api.aws",
            ),
            (
                "Lambda",
                "lambda",
                Regional,
                "us-gov-east-1",
                true,
                false,
                "https://lambda-fips.us-gov-east-1.amazonaws.com",
            ),
            (
                "Bedrock",
                "bedrock",
                Regional,
                "us-gov-east-1",
                true,
                false,
                "https://bedrock-fips.us-gov-east-1.amazonaws.com",
            ),
            (
                "Secrets Manager",
                "secretsmanager",
                SecretsManager,
                "us-gov-east-1",
                true,
                true,
                "https://secretsmanager-fips.us-gov-east-1.amazonaws.com",
            ),
            (
                "ECR",
                "ecr",
                Ecr,
                "us-east-1",
                true,
                false,
                "https://api.ecr-fips.us-east-1.amazonaws.com",
            ),
            ("ECR", "ecr", Ecr, "us-east-1", true, true, "https://ecr-fips.us-east-1.api.aws"),
        ] {
            let config = SdkConfig::builder()
                .region(Region::new(region))
                .use_fips(fips)
                .use_dual_stack(dual_stack)
                .build();
            assert_eq!(resolve(&config, service, name, rules).unwrap(), expected);
        }
    }

    #[test]
    fn custom_endpoint_honors_the_shared_config_precedence() {
        #[derive(Debug)]
        struct ServiceEndpoint;

        impl LoadServiceConfig for ServiceEndpoint {
            fn load_config(&self, key: ServiceConfigKey<'_>) -> Option<String> {
                assert_eq!(key.service_id(), "EC2");
                assert_eq!(key.env(), "AWS_ENDPOINT_URL");
                assert_eq!(key.profile(), "endpoint_url");
                Some("https://service.example.invalid/ec2".into())
            }
        }

        let mut builder = SdkConfig::builder()
            .endpoint_url("https://global.example.invalid/ec2")
            .service_config(ServiceEndpoint);
        builder.insert_origin("endpoint_url", Origin::shared_environment_variable());
        let config = builder.build();
        assert_eq!(
            resolve(&config, "EC2", "ec2", EndpointRules::GovCloudFips).unwrap(),
            "https://service.example.invalid/ec2"
        );
        let mut builder = config.to_builder();
        builder.insert_origin("endpoint_url", Origin::shared_config());
        let config = builder.build();
        assert_eq!(
            resolve(&config, "EC2", "ec2", EndpointRules::GovCloudFips).unwrap(),
            "https://global.example.invalid/ec2"
        );
        assert!(
            resolve(
                &config.to_builder().use_fips(true).build(),
                "EC2",
                "ec2",
                EndpointRules::GovCloudFips
            )
            .unwrap_err()
            .contains("FIPS")
        );
        assert!(
            resolve(
                &config.to_builder().use_dual_stack(true).build(),
                "EC2",
                "ec2",
                EndpointRules::GovCloudFips
            )
            .unwrap_err()
            .contains("Dualstack")
        );
    }
}
