use std::path::PathBuf;
use std::str::FromStr;

use crate::util::get_writer_for_file_or_stdout;

/// Inspect a cloud credential and derive the effective identity and blast radius.
#[derive(Debug)]
pub struct AccessMapArgs {
    /// Cloud provider for identity mapping
    pub provider: AccessMapProvider,

    /// Path to a credential artifact (for example, a GCP key or Azure credential document)
    pub credential_path: Option<PathBuf>,

    pub analysis: BlastRadiusOptions,

    pub output_args: AccessMapOutputArgs,
}

/// Explicitly bounded cloud scope expansion during blast-radius mapping.
/// Defaults retain the provider-selected scope; assessments are generated automatically.
#[derive(Debug, Clone, Default)]
pub struct BlastRadiusOptions {
    /// Inspect this AWS region (repeat for up to 8 regions; default: SDK-selected region)
    pub aws_regions: Vec<String>,

    /// Also inspect this GCP project (repeat for up to 7 additional projects, plus the home project)
    pub gcp_projects: Vec<String>,
}

impl BlastRadiusOptions {
    pub fn is_requested(&self) -> bool {
        !self.aws_regions.is_empty() || !self.gcp_projects.is_empty()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.aws_regions.len() > 8 {
            anyhow::bail!("blast-radius scope expansion is limited to 8 AWS regions");
        }
        if self.gcp_projects.len() > 7 {
            anyhow::bail!(
                "blast-radius scope expansion is limited to 7 additional GCP projects, reserving one scope for the home project"
            );
        }
        for region in &self.aws_regions {
            parse_aws_region(region).map_err(anyhow::Error::msg)?;
        }
        for scope in &self.gcp_projects {
            parse_scope(scope).map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }
}

pub(crate) fn parse_aws_region(value: &str) -> Result<String, String> {
    parse_scope(value)?;
    if !value.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
        return Err(
            "expected a lowercase AWS region identifier, using letters, digits and hyphens".into(),
        );
    }
    Ok(value.to_owned())
}

pub(crate) fn parse_scope(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b':'))
        || !value.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(
            "expected an explicit region or project identifier, without paths or wildcards".into(),
        );
    }
    Ok(value.to_owned())
}

#[derive(Debug, Clone)]
pub struct AccessMapOutputArgs {
    /// Write output to the specified path (stdout if not given)
    pub output: Option<PathBuf>,

    /// Output format
    pub format: AccessMapOutputFormat,
}

impl AccessMapOutputArgs {
    /// Return a writer for the specified output destination
    pub fn get_writer(&self) -> std::io::Result<Box<dyn std::io::Write>> {
        get_writer_for_file_or_stdout(self.output.as_ref())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccessMapOutputFormat {
    /// Pretty-printed JSON
    Json,

    /// Standalone HTML blast-radius report
    Html,
}

crate::cli::impl_cli_enum!(AccessMapOutputFormat {
    Json => "json",
    Html => "html",
});

/// Supported cloud providers for identity mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessMapProvider {
    /// Amazon Web Services
    Aws,
    /// Google Cloud Platform
    Gcp,
    /// Microsoft Azure
    Azure,
    /// GitHub
    Github,
    /// GitLab
    Gitlab,
    /// Slack
    Slack,
    /// PostgreSQL database
    Postgres,
    /// MongoDB database
    Mongodb,
    /// Hugging Face
    Huggingface,
    /// Gitea
    Gitea,
    /// Bitbucket
    Bitbucket,
    /// Buildkite
    Buildkite,
    /// Harness
    Harness,
    /// OpenAI
    Openai,
    /// Anthropic
    Anthropic,
    /// Salesforce
    Salesforce,
    /// Weights & Biases
    Weightsandbiases,
    /// Microsoft Teams
    Microsoftteams,
    /// Airtable
    Airtable,
    /// Alibaba Cloud
    Alibaba,
    /// CircleCI
    Circleci,
    /// DigitalOcean
    Digitalocean,
    /// Fastly
    Fastly,
    /// HubSpot
    Hubspot,
    /// IBM Cloud
    Ibmcloud,
    /// SendGrid
    Sendgrid,
    /// Brevo (Sendinblue)
    Sendinblue,
    /// Stripe
    Stripe,
    /// Terraform Cloud
    Terraform,
    /// Square
    Square,
    /// Jira
    Jira,
    /// MySQL database
    Mysql,
    /// Algolia
    Algolia,
    /// Auth0
    Auth0,
    /// PayPal
    Paypal,
    /// Plaid
    Plaid,
    /// Shopify
    Shopify,
    /// Zendesk
    Zendesk,
    /// JFrog Artifactory
    Artifactory,
    /// JFrog Xray
    Xray,
    /// monday.com
    Monday,
    /// Asana
    Asana,
    /// Pinecone
    Pinecone,
}

impl FromStr for AccessMapProvider {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aws" => Ok(Self::Aws),
            "gcp" => Ok(Self::Gcp),
            "azure" => Ok(Self::Azure),
            "github" => Ok(Self::Github),
            "gitlab" => Ok(Self::Gitlab),
            "slack" => Ok(Self::Slack),
            "postgres" => Ok(Self::Postgres),
            "mongodb" | "mongo" => Ok(Self::Mongodb),
            "huggingface" | "hf" => Ok(Self::Huggingface),
            "gitea" => Ok(Self::Gitea),
            "bitbucket" => Ok(Self::Bitbucket),
            "buildkite" => Ok(Self::Buildkite),
            "harness" => Ok(Self::Harness),
            "openai" => Ok(Self::Openai),
            "anthropic" => Ok(Self::Anthropic),
            "salesforce" => Ok(Self::Salesforce),
            "weightsandbiases" | "weights-and-biases" | "wandb" => Ok(Self::Weightsandbiases),
            "microsoftteams" | "microsoft-teams" | "msteams" => Ok(Self::Microsoftteams),
            "airtable" => Ok(Self::Airtable),
            "alibaba" | "aliyun" => Ok(Self::Alibaba),
            "circleci" => Ok(Self::Circleci),
            "digitalocean" | "digital-ocean" | "do" => Ok(Self::Digitalocean),
            "fastly" => Ok(Self::Fastly),
            "hubspot" | "hub-spot" => Ok(Self::Hubspot),
            "ibmcloud" | "ibm-cloud" | "ibm" => Ok(Self::Ibmcloud),
            "sendgrid" | "send-grid" => Ok(Self::Sendgrid),
            "sendinblue" | "send-in-blue" | "brevo" => Ok(Self::Sendinblue),
            "stripe" => Ok(Self::Stripe),
            "terraform" | "tfc" => Ok(Self::Terraform),
            "square" => Ok(Self::Square),
            "jira" => Ok(Self::Jira),
            "mysql" => Ok(Self::Mysql),
            "algolia" => Ok(Self::Algolia),
            "auth0" => Ok(Self::Auth0),
            "paypal" | "pay-pal" => Ok(Self::Paypal),
            "plaid" => Ok(Self::Plaid),
            "shopify" => Ok(Self::Shopify),
            "zendesk" => Ok(Self::Zendesk),
            "artifactory" | "jfrog-art" => Ok(Self::Artifactory),
            "xray" | "jfrog-xray" => Ok(Self::Xray),
            "monday" | "monday.com" => Ok(Self::Monday),
            "asana" => Ok(Self::Asana),
            "pinecone" | "pinecone.io" => Ok(Self::Pinecone),
            _ => Err(format!(
                "invalid provider `{raw}`; expected one of: {}",
                ACCESS_MAP_PROVIDER_NAMES.join(", ")
            )),
        }
    }
}

const ACCESS_MAP_PROVIDER_NAMES: &[&str] = &[
    "aws",
    "gcp",
    "azure",
    "github",
    "gitlab",
    "slack",
    "postgres",
    "mongodb",
    "huggingface",
    "gitea",
    "bitbucket",
    "buildkite",
    "harness",
    "openai",
    "anthropic",
    "salesforce",
    "weightsandbiases",
    "microsoftteams",
    "airtable",
    "alibaba",
    "circleci",
    "digitalocean",
    "fastly",
    "hubspot",
    "ibmcloud",
    "sendgrid",
    "sendinblue",
    "stripe",
    "terraform",
    "square",
    "jira",
    "mysql",
    "algolia",
    "auth0",
    "paypal",
    "plaid",
    "shopify",
    "zendesk",
    "artifactory",
    "xray",
    "monday",
    "asana",
    "pinecone",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_regions_are_rejected_before_provider_execution() {
        for region in ["US-EAST-1", "us.east-1", "us:east-1", "", "../us-east-1"] {
            assert!(parse_aws_region(region).is_err(), "{region}");
            let options =
                BlastRadiusOptions { aws_regions: vec![region.into()], ..Default::default() };
            assert!(options.validate().is_err());
        }
        for region in ["us-east-1", "us-gov-west-1", "cn-north-1"] {
            assert_eq!(parse_aws_region(region).unwrap(), region);
        }
        // GCP's domain-scoped project vocabulary remains independent.
        assert!(parse_scope("example.com:project").is_ok());
    }

    #[test]
    fn gcp_scope_validation_reserves_room_for_each_credentials_home_project() {
        let mut options = BlastRadiusOptions {
            gcp_projects: (0..7).map(|index| format!("project-{index}")).collect(),
            ..Default::default()
        };
        assert!(options.validate().is_ok());
        options.gcp_projects.push("project-7".into());
        assert!(options.validate().is_err());
    }
}
