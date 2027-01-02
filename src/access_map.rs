use std::collections::BTreeMap;
use std::io::Write;

use anyhow::{Context, Result};
use jiff::Timestamp;
use kingfisher_core::json_de::{self, JsonObj};
use kingfisher_scanner::validation::betterleaks::BetterleaksAnalysisEvidence;
#[cfg(feature = "schemars")]
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use crate::cli::commands::access_map::{
    AccessMapArgs, AccessMapOutputFormat, AccessMapProvider, BlastRadiusOptions,
};

mod assessment;
pub use assessment::AccessAssessment;
mod alibaba;
mod anthropic;
mod artifactory;
mod asana;
mod auth0;
pub(crate) mod aws;
mod azure;
mod azure_devops;
pub(crate) mod betterleaks;
mod bitbucket;
mod buildkite;
mod circleci;
mod digitalocean;
mod fastly;
pub(crate) use fastly::FastlyValidationActivity;
mod gcp;
mod gitea;
mod github;
mod gitlab;
mod hubspot;
mod ibm_cloud;
mod jfrog;
mod jira;
mod microsoft_teams;
mod monday;
pub(crate) mod mongodb;
pub(crate) mod mysql;
mod openai;
mod pinecone;
mod plaid;
pub(crate) mod postgres;
pub(crate) mod report;
mod salesforce;
mod sendinblue;
mod shopify;
mod stripe;
mod terraform;
mod xray;
mod zendesk;

/// Trait for access map providers that map a single token to an access profile.
///
/// This covers the majority of providers (GitHub, GitLab, Slack, HuggingFace,
/// Gitea, Bitbucket). Providers with more complex credentials (AWS, GCP, Azure,
/// Postgres, MongoDB) use their own custom interfaces.
pub trait TokenAccessMapper: Send + Sync {
    /// The cloud/platform name for results (e.g., `"github"`, `"slack"`).
    fn cloud_name(&self) -> &'static str;

    /// Maps a single token to an access map result.
    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult>;
}

/// Run the identity mapping workflow for the selected cloud provider.
pub fn run(args: AccessMapArgs) -> Result<()> {
    run_with_policy(args, crate::cli::global::TlsMode::Strict, false)
}

/// Run the identity mapping workflow with explicit CLI TLS and SSRF policy.
pub fn run_with_policy(
    args: AccessMapArgs,
    tls_mode: crate::cli::global::TlsMode,
    allow_internal_ips: bool,
) -> Result<()> {
    let result = map_credential_with_policy(&args, tls_mode, allow_internal_ips)?;

    let mut writer = args.output_args.get_writer()?;
    match args.output_args.format {
        AccessMapOutputFormat::Json => {
            json_de::write_json(&mut *writer, &result.to_json(), true)?;
            writeln!(writer)?;
        }
        AccessMapOutputFormat::Html => {
            let html = report::render_html_report_multi(&[result])?;
            writer.write_all(html.as_bytes())?;
        }
    }

    Ok(())
}

#[inline(never)]
fn read_provider_credential(
    args: &AccessMapArgs,
    provider: &str,
    credential_label: &str,
    custom_missing: Option<&str>,
) -> Result<String> {
    if let Some(missing) = custom_missing {
        read_credential_file(args, credential_label, missing)
    } else {
        read_credential_file(
            args,
            credential_label,
            &format!("{provider} access-map requires a validated token from scan results"),
        )
    }
}

struct CliCredentialEntry {
    provider: AccessMapProvider,
    provider_name: &'static str,
    label: &'static str,
    custom_missing: Option<&'static str>,
    mapper: fn(&str) -> Result<AccessMapResult>,
}

const CLI_CREDENTIAL_PROVIDERS: &[CliCredentialEntry] = &[
    CliCredentialEntry {
        provider: AccessMapProvider::Github,
        provider_name: "GitHub",
        label: "GitHub token",
        custom_missing: None,
        mapper: github::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Gitlab,
        provider_name: "GitLab",
        label: "GitLab token",
        custom_missing: None,
        mapper: gitlab::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Gitea,
        provider_name: "Gitea",
        label: "Gitea token",
        custom_missing: None,
        mapper: gitea::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Bitbucket,
        provider_name: "Bitbucket",
        label: "Bitbucket token",
        custom_missing: None,
        mapper: bitbucket::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Buildkite,
        provider_name: "Buildkite",
        label: "Buildkite token",
        custom_missing: None,
        mapper: buildkite::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Openai,
        provider_name: "OpenAI",
        label: "OpenAI credential",
        custom_missing: Some(
            "OpenAI access-map requires a credential file or a validated token from scan results",
        ),
        mapper: openai::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Anthropic,
        provider_name: "Anthropic",
        label: "Anthropic token",
        custom_missing: Some(
            "Anthropic access-map requires a credential file or a validated token from scan results",
        ),
        mapper: anthropic::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Salesforce,
        provider_name: "Salesforce",
        label: "Salesforce credential file",
        custom_missing: Some(
            "Salesforce access-map requires a credential file with token and instance",
        ),
        mapper: salesforce::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Microsoftteams,
        provider_name: "Microsoft Teams",
        label: "Microsoft Teams webhook URL",
        custom_missing: Some(
            "Microsoft Teams access-map requires a file containing the webhook URL",
        ),
        mapper: microsoft_teams::map_access_from_webhook_url,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Alibaba,
        provider_name: "Alibaba",
        label: "Alibaba credential file",
        custom_missing: Some(
            "Alibaba access-map requires a credential file with an access key pair",
        ),
        mapper: alibaba::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Circleci,
        provider_name: "CircleCI",
        label: "CircleCI token",
        custom_missing: None,
        mapper: circleci::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Digitalocean,
        provider_name: "DigitalOcean",
        label: "DigitalOcean token",
        custom_missing: None,
        mapper: digitalocean::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Fastly,
        provider_name: "Fastly",
        label: "Fastly token",
        custom_missing: None,
        mapper: fastly::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Hubspot,
        provider_name: "HubSpot",
        label: "HubSpot token",
        custom_missing: None,
        mapper: hubspot::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Ibmcloud,
        provider_name: "IBM Cloud",
        label: "IBM Cloud API key",
        custom_missing: None,
        mapper: ibm_cloud::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Sendinblue,
        provider_name: "Brevo (Sendinblue)",
        label: "Brevo (Sendinblue) token",
        custom_missing: None,
        mapper: sendinblue::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Stripe,
        provider_name: "Stripe",
        label: "Stripe token",
        custom_missing: None,
        mapper: stripe::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Terraform,
        provider_name: "Terraform",
        label: "Terraform token",
        custom_missing: None,
        mapper: terraform::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Auth0,
        provider_name: "Auth0",
        label: "Auth0 credential file",
        custom_missing: Some(
            "Auth0 access-map requires a credential file with client_id, client_secret, and domain",
        ),
        mapper: auth0::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Plaid,
        provider_name: "Plaid",
        label: "Plaid credential file",
        custom_missing: Some(
            "Plaid access-map requires a credential file with client_id and secret",
        ),
        mapper: plaid::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Shopify,
        provider_name: "Shopify",
        label: "Shopify credential file",
        custom_missing: Some(
            "Shopify access-map requires a credential file with token and subdomain",
        ),
        mapper: shopify::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Zendesk,
        provider_name: "Zendesk",
        label: "Zendesk credential file",
        custom_missing: Some(
            "Zendesk access-map requires a credential file with token and subdomain",
        ),
        mapper: zendesk::map_access_from_credential_str,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Monday,
        provider_name: "monday.com",
        label: "monday.com token",
        custom_missing: None,
        mapper: monday::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Asana,
        provider_name: "Asana",
        label: "Asana token",
        custom_missing: None,
        mapper: asana::map_access_from_token,
    },
    CliCredentialEntry {
        provider: AccessMapProvider::Pinecone,
        provider_name: "Pinecone",
        label: "Pinecone token",
        custom_missing: Some("Pinecone access-map requires a validated API key from scan results"),
        mapper: pinecone::map_access_from_token,
    },
];

struct CliBetterleaksEntry {
    provider: AccessMapProvider,
    label: &'static str,
    missing: &'static str,
    rule_id: &'static str,
}

const CLI_BETTERLEAKS_PROVIDERS: &[CliBetterleaksEntry] = &[
    CliBetterleaksEntry {
        provider: AccessMapProvider::Huggingface,
        label: "Hugging Face token",
        missing: "Hugging Face access-map requires a file path containing the token",
        rule_id: "betterleaks.huggingface-access-token",
    },
    CliBetterleaksEntry {
        provider: AccessMapProvider::Harness,
        label: "Harness API token",
        missing: "Harness access-map requires a file path containing the API token",
        rule_id: "betterleaks.harness-api-key",
    },
    CliBetterleaksEntry {
        provider: AccessMapProvider::Airtable,
        label: "Airtable token",
        missing: "Airtable access-map requires a file path containing the token",
        rule_id: "betterleaks.airtable-personnal-access-token",
    },
    CliBetterleaksEntry {
        provider: AccessMapProvider::Sendgrid,
        label: "SendGrid token",
        missing: "SendGrid access-map requires a file path containing the API key",
        rule_id: "betterleaks.sendgrid-api-token",
    },
    CliBetterleaksEntry {
        provider: AccessMapProvider::Square,
        label: "Square token",
        missing: "Square access-map requires a file path containing the access token",
        rule_id: "betterleaks.square-access-token",
    },
];

#[inline(never)]
fn dispatch_cli_request(
    args: &AccessMapArgs,
    activity_before: Timestamp,
    tls_mode: crate::cli::global::TlsMode,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    if let Some(entry) = CLI_CREDENTIAL_PROVIDERS.iter().find(|e| e.provider == args.provider) {
        let raw =
            read_provider_credential(args, entry.provider_name, entry.label, entry.custom_missing)?;
        return (entry.mapper)(&raw);
    }
    if let Some(entry) = CLI_BETTERLEAKS_PROVIDERS.iter().find(|e| e.provider == args.provider) {
        return map_cli_token_via_betterleaks(
            args,
            entry.label,
            entry.missing,
            entry.rule_id,
            allow_internal_ips,
        );
    }
    let lax_tls = matches!(tls_mode, crate::cli::global::TlsMode::Off);
    match &args.provider {
        AccessMapProvider::Gcp => {
            gcp::map_access_with_options(args.credential_path.as_deref(), &args.analysis)
        }
        AccessMapProvider::Aws => aws::map_access(args),
        AccessMapProvider::Azure => azure::map_access(args, activity_before),
        AccessMapProvider::Slack => map_cli_slack_via_betterleaks(args, allow_internal_ips),
        AccessMapProvider::Postgres => {
            postgres::map_access_with_policy(args, lax_tls, allow_internal_ips)
        }
        AccessMapProvider::Mongodb => {
            mongodb::map_access_with_policy(args, lax_tls, allow_internal_ips)
        }
        AccessMapProvider::Weightsandbiases => {
            map_cli_wandb_via_betterleaks(args, allow_internal_ips)
        }
        AccessMapProvider::Jira => jira::map_access_with_policy(args, allow_internal_ips),
        AccessMapProvider::Mysql => {
            mysql::map_access_with_policy(args, lax_tls, allow_internal_ips)
        }
        AccessMapProvider::Algolia => map_cli_algolia_via_betterleaks(args, allow_internal_ips),
        AccessMapProvider::Paypal => map_cli_paypal_via_betterleaks(args, allow_internal_ips),
        AccessMapProvider::Artifactory => {
            artifactory::map_access_with_policy(args, allow_internal_ips)
        }
        AccessMapProvider::Xray => xray::map_access_with_policy(args, allow_internal_ips),
        _ => unreachable!("all CLI access-map providers are handled above"),
    }
}

/// A validated credential that can be mapped to an identity.
#[derive(Clone, Debug)]
pub enum AccessMapRequest {
    /// A custom Betterleaks v2 analysis expression.
    Betterleaks(Box<betterleaks::AnalysisRequest>),
    /// AWS access key credentials.
    Aws {
        access_key: String,
        secret_key: String,
        session_token: Option<String>,
        fingerprint: String,
    },
    /// A GCP service account JSON document.
    Gcp { credential_json: String, fingerprint: String },
    /// A Google API key.
    GcpApiKey { api_key: String, fingerprint: String },
    /// An Azure Storage, Entra client-credential, or OAuth2 token document.
    Azure { credential_json: String, containers: Option<Vec<String>>, fingerprint: String },
    /// An Azure DevOps personal access token with organization.
    AzureDevops { token: String, organization: String, fingerprint: String },
    /// A GitHub token.
    Github { token: String, fingerprint: String },
    /// A token for the exact GitHub API instance used during validation.
    GithubAt { token: String, fingerprint: String, api_endpoint: String },
    /// A GitLab token.
    Gitlab { token: String, fingerprint: String },
    /// A token for the exact GitLab API instance used during validation.
    GitlabAt { token: String, fingerprint: String, api_endpoint: String },
    /// A Slack token.
    Slack { token: String, fingerprint: String },
    /// A Postgres connection URI.
    Postgres { uri: String, lax_tls: bool, allow_internal_ips: bool, fingerprint: String },
    /// A MongoDB connection URI.
    MongoDB { uri: String, lax_tls: bool, allow_internal_ips: bool, fingerprint: String },
    /// A Hugging Face token.
    HuggingFace { token: String, fingerprint: String },
    /// A Gitea token.
    Gitea { token: String, fingerprint: String },
    /// A token for the exact Gitea API instance used during validation.
    GiteaAt { token: String, fingerprint: String, api_endpoint: String },
    /// A Bitbucket token.
    Bitbucket { token: String, fingerprint: String },
    /// A Buildkite token.
    Buildkite { token: String, fingerprint: String },
    /// A Harness API token (x-api-key).
    Harness { token: String, fingerprint: String },
    /// An OpenAI API token.
    OpenAI { token: String, fingerprint: String },
    /// An Anthropic API token.
    Anthropic { token: String, fingerprint: String },
    /// A Salesforce access token plus instance domain.
    Salesforce { token: String, instance: String, fingerprint: String },
    /// A Weights & Biases API token.
    WeightsAndBiases { token: String, fingerprint: String },
    /// A Microsoft Teams Incoming Webhook URL.
    MicrosoftTeams { webhook_url: String, fingerprint: String },
    /// An Airtable API token.
    Airtable { token: String, fingerprint: String },
    /// Alibaba Cloud access key credentials.
    Alibaba {
        access_key: String,
        secret_key: String,
        session_token: Option<String>,
        fingerprint: String,
    },
    /// A CircleCI API token.
    CircleCI { token: String, fingerprint: String },
    /// A DigitalOcean API token.
    DigitalOcean { token: String, fingerprint: String },
    /// A Fastly API token.
    Fastly { token: String, fingerprint: String },
    /// A HubSpot API token.
    HubSpot { token: String, fingerprint: String },
    /// An IBM Cloud API key.
    IbmCloud { token: String, fingerprint: String },
    /// A SendGrid API token.
    SendGrid { token: String, fingerprint: String },
    /// A Brevo (Sendinblue) API token.
    Sendinblue { token: String, fingerprint: String },
    /// A Stripe API key.
    Stripe { token: String, fingerprint: String },
    /// A Terraform Cloud API token.
    Terraform { token: String, fingerprint: String },
    /// A Square API token.
    Square { token: String, fingerprint: String },
    /// A Jira API token with base URL.
    Jira { token: String, base_url: String, allow_internal_ips: bool, fingerprint: String },
    /// A MySQL connection URI.
    MySQL { uri: String, lax_tls: bool, allow_internal_ips: bool, fingerprint: String },
    /// An Algolia app_id + api_key pair.
    Algolia { app_id: String, api_key: String, fingerprint: String },
    /// Auth0 client credentials (client_id + client_secret + domain).
    Auth0 {
        client_id: String,
        client_secret: String,
        domain: String,
        allow_internal_ips: bool,
        fingerprint: String,
    },
    /// PayPal client credentials (client_id + client_secret).
    PayPal { client_id: String, client_secret: String, fingerprint: String },
    /// Plaid API credentials (client_id + secret).
    Plaid { client_id: String, secret: String, fingerprint: String },
    /// A Shopify access token with store subdomain.
    Shopify { token: String, subdomain: String, fingerprint: String },
    /// A Zendesk API token with subdomain.
    Zendesk { token: String, subdomain: String, fingerprint: String },
    /// A JFrog Artifactory token with optional base URL.
    Artifactory {
        token: String,
        base_url: Option<String>,
        allow_internal_ips: bool,
        fingerprint: String,
    },
    /// A JFrog Xray token with optional base URL.
    Xray { token: String, base_url: Option<String>, allow_internal_ips: bool, fingerprint: String },
    /// A monday.com API token.
    Monday { token: String, fingerprint: String },
    /// An Asana personal access token / OAuth token.
    Asana { token: String, fingerprint: String },
    /// A Pinecone API key.
    Pinecone { token: String, fingerprint: String },
}

impl AccessMapRequest {
    /// Finding fingerprint attached to this credential occurrence.
    pub(crate) fn finding_fingerprint(&self) -> &str {
        match self {
            Self::Betterleaks(request) => &request.fingerprint,
            Self::Aws { fingerprint, .. }
            | Self::Gcp { fingerprint, .. }
            | Self::GcpApiKey { fingerprint, .. }
            | Self::Azure { fingerprint, .. }
            | Self::AzureDevops { fingerprint, .. }
            | Self::Github { fingerprint, .. }
            | Self::GithubAt { fingerprint, .. }
            | Self::Gitlab { fingerprint, .. }
            | Self::GitlabAt { fingerprint, .. }
            | Self::Slack { fingerprint, .. }
            | Self::Postgres { fingerprint, .. }
            | Self::MongoDB { fingerprint, .. }
            | Self::HuggingFace { fingerprint, .. }
            | Self::Gitea { fingerprint, .. }
            | Self::GiteaAt { fingerprint, .. }
            | Self::Bitbucket { fingerprint, .. }
            | Self::Buildkite { fingerprint, .. }
            | Self::Harness { fingerprint, .. }
            | Self::OpenAI { fingerprint, .. }
            | Self::Anthropic { fingerprint, .. }
            | Self::Salesforce { fingerprint, .. }
            | Self::WeightsAndBiases { fingerprint, .. }
            | Self::MicrosoftTeams { fingerprint, .. }
            | Self::Airtable { fingerprint, .. }
            | Self::Alibaba { fingerprint, .. }
            | Self::CircleCI { fingerprint, .. }
            | Self::DigitalOcean { fingerprint, .. }
            | Self::Fastly { fingerprint, .. }
            | Self::HubSpot { fingerprint, .. }
            | Self::IbmCloud { fingerprint, .. }
            | Self::SendGrid { fingerprint, .. }
            | Self::Sendinblue { fingerprint, .. }
            | Self::Stripe { fingerprint, .. }
            | Self::Terraform { fingerprint, .. }
            | Self::Square { fingerprint, .. }
            | Self::Jira { fingerprint, .. }
            | Self::MySQL { fingerprint, .. }
            | Self::Algolia { fingerprint, .. }
            | Self::Auth0 { fingerprint, .. }
            | Self::PayPal { fingerprint, .. }
            | Self::Plaid { fingerprint, .. }
            | Self::Shopify { fingerprint, .. }
            | Self::Zendesk { fingerprint, .. }
            | Self::Artifactory { fingerprint, .. }
            | Self::Xray { fingerprint, .. }
            | Self::Monday { fingerprint, .. }
            | Self::Asana { fingerprint, .. }
            | Self::Pinecone { fingerprint, .. } => fingerprint,
        }
    }
}

/// One credential mapping request plus every finding occurrence that supplied it.
#[derive(Clone, Debug)]
pub(crate) struct CollectedAccessMapRequest {
    pub request: AccessMapRequest,
    pub finding_fingerprints: Vec<String>,
    pub fastly_activity: Option<FastlyValidationActivity>,
    pub betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
}

/// Structured output describing the resolved identity and its risk profile.
#[derive(Debug, Clone)]
pub struct AccessMapResult {
    /// Cloud name such as "gcp", "aws", or "azure".
    pub cloud: String,

    /// Unique fingerprint of the finding.
    pub fingerprint: Option<String>,

    /// Summary of the resolved identity.
    pub identity: AccessSummary,

    /// Roles or bindings directly associated with the identity.
    pub roles: Vec<RoleBinding>,
    /// Aggregated permission findings.
    pub permissions: PermissionSummary,

    /// Resources impacted by the credential.
    pub resources: Vec<ResourceExposure>,

    /// Overall severity score.
    pub severity: Severity,
    /// Guidance for remediation.
    pub recommendations: Vec<String>,
    /// Additional risk notes derived from permissions and impersonation exposure.
    pub risk_notes: Vec<String>,

    /// Optional credential metadata.
    pub token_details: Option<AccessTokenDetails>,
    /// Optional provider metadata (for GitLab instance details, etc.).
    pub provider_metadata: Option<ProviderMetadata>,
}

impl AccessMapResult {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("cloud", &self.cloud);
        o.opt_str_null("fingerprint", self.fingerprint.as_deref());
        o.val("identity", self.identity.to_json());
        o.vals("roles", self.roles.iter().map(RoleBinding::to_json).collect());
        o.val("permissions", self.permissions.to_json());
        o.vals("resources", self.resources.iter().map(ResourceExposure::to_json).collect());
        o.str("severity", self.severity.as_json_str());
        o.strs("recommendations", &self.recommendations);
        o.strs("risk_notes", &self.risk_notes);
        o.opt_val("token_details", self.token_details.as_ref().map(AccessTokenDetails::to_json));
        o.opt_val(
            "provider_metadata",
            self.provider_metadata.as_ref().map(ProviderMetadata::to_json),
        );
        o.into_value()
    }
}

impl Serialize for AccessMapResult {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Debug)]
pub(crate) struct AccessMapAttempt {
    pub result: AccessMapResult,
    pub succeeded: bool,
}

/// Access-map output retained by scans together with alert correlation metadata.
#[derive(Debug, Clone)]
pub(crate) struct ScanAccessMapResult {
    pub result: AccessMapResult,
    pub finding_fingerprints: Vec<String>,
    pub mapping_succeeded: bool,
}

/// Identity details such as email or ARN.
#[derive(Debug, Clone)]
pub struct AccessSummary {
    /// A stable identifier for the identity (email, ARN, or SPN).
    pub id: String,
    /// Identity type such as service account or user.
    pub access_type: String,
    /// Optional project or subscription identifier.
    pub project: Option<String>,
    /// Optional tenant identifier.
    pub tenant: Option<String>,
    /// Optional AWS-style account identifier.
    pub account_id: Option<String>,
}

impl AccessSummary {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("id", &self.id);
        o.str("access_type", &self.access_type);
        o.opt_str_null("project", self.project.as_deref());
        o.opt_str_null("tenant", self.tenant.as_deref());
        o.opt_str_null("account_id", self.account_id.as_deref());
        o.into_value()
    }
}

impl Serialize for AccessSummary {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// A single role or binding and its permissions.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct RoleBinding {
    /// Name of the role (for example, `roles/editor`).
    pub name: String,
    /// Source of the role (direct, inherited, etc.).
    pub source: String,
    /// Expanded permissions associated with the role.
    pub permissions: Vec<String>,
}

impl RoleBinding {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("name", &self.name);
        o.str("source", &self.source);
        o.strs("permissions", &self.permissions);
        o.into_value()
    }
}

impl Serialize for RoleBinding {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Summarized permissions grouped by risk profile.
#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct PermissionSummary {
    /// Administrator or owner-level permissions.
    pub admin: Vec<String>,
    /// Permissions that allow privilege escalation.
    pub privilege_escalation: Vec<String>,
    /// Risky permissions with broad or sensitive access.
    pub risky: Vec<String>,
    /// Lower-risk read-only permissions.
    pub read_only: Vec<String>,
}

impl PermissionSummary {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.strs("admin", &self.admin);
        o.strs("privilege_escalation", &self.privilege_escalation);
        o.strs("risky", &self.risky);
        o.strs("read_only", &self.read_only);
        o.into_value()
    }

    pub fn is_empty(&self) -> bool {
        self.admin.is_empty()
            && self.privilege_escalation.is_empty()
            && self.risky.is_empty()
            && self.read_only.is_empty()
    }

    pub fn total(&self) -> usize {
        self.admin.len() + self.privilege_escalation.len() + self.risky.len() + self.read_only.len()
    }

    /// Sort and deduplicate all four permission buckets in place.
    #[inline(never)]
    pub(crate) fn sort_and_dedup(&mut self) {
        for bucket in
            [&mut self.admin, &mut self.privilege_escalation, &mut self.risky, &mut self.read_only]
        {
            kingfisher_core::sort_dedup(bucket);
        }
    }
}

impl Serialize for PermissionSummary {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Exposed resources and their assessed risk.
#[derive(Debug, Clone)]
pub struct ResourceExposure {
    /// Resource type such as project or bucket.
    pub resource_type: String,
    /// Resource name.
    pub name: String,
    /// Permissions that grant visibility or access to the resource.
    pub permissions: Vec<String>,
    /// Risk level.
    pub risk: String,
    /// Human-readable justification.
    pub reason: String,
}

impl ResourceExposure {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("resource_type", &self.resource_type);
        o.str("name", &self.name);
        o.strs("permissions", &self.permissions);
        o.str("risk", &self.risk);
        o.str("reason", &self.reason);
        o.into_value()
    }
}

impl Serialize for ResourceExposure {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Severity classification for the credential.
#[derive(Debug, Clone, Copy)]
pub enum Severity {
    /// No positive capability evidence established the credential risk.
    Unknown,
    /// Low risk.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
    /// Critical risk.
    Critical,
}

impl Severity {
    const fn as_json_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

impl Serialize for Severity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_json_str())
    }
}

/// Optional metadata for access tokens.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AccessTokenDetails {
    pub name: Option<String>,
    pub username: Option<String>,
    pub account_type: Option<String>,
    pub company: Option<String>,
    pub location: Option<String>,
    pub email: Option<String>,
    pub url: Option<String>,
    pub token_type: Option<String>,
    pub created_at: Option<String>,
    /// Provider-reported timestamp or date for this credential's last recorded use.
    pub last_used_at: Option<String>,
    pub expires_at: Option<String>,
    pub user_id: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Vec::is_empty", default))]
    pub scopes: Vec<String>,
}

impl AccessTokenDetails {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_str_null("name", self.name.as_deref());
        o.opt_str_null("username", self.username.as_deref());
        o.opt_str_null("account_type", self.account_type.as_deref());
        o.opt_str_null("company", self.company.as_deref());
        o.opt_str_null("location", self.location.as_deref());
        o.opt_str_null("email", self.email.as_deref());
        o.opt_str_null("url", self.url.as_deref());
        o.opt_str_null("token_type", self.token_type.as_deref());
        o.opt_str_null("created_at", self.created_at.as_deref());
        o.opt_str_null("last_used_at", self.last_used_at.as_deref());
        o.opt_str_null("expires_at", self.expires_at.as_deref());
        o.opt_str_null("user_id", self.user_id.as_deref());
        o.nonempty_strs("scopes", &self.scopes);
        o.into_value()
    }
}

impl Serialize for AccessTokenDetails {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Optional metadata about the provider instance.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct ProviderMetadata {
    /// Public Expr analysis output. Private validation handoff data is never included.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub betterleaks_analysis: Option<serde_json::Value>,
    pub version: Option<String>,
    pub enterprise: Option<bool>,
    /// Provider source of the credential-specific last-use timestamp, when available.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub credential_last_used_source: Option<String>,
    /// Read-only evidence explaining how permissions and identity paths were derived.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub authorization_evidence: Option<AuthorizationEvidence>,
}

impl ProviderMetadata {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_val("betterleaks_analysis", self.betterleaks_analysis.clone());
        o.opt_str_null("version", self.version.as_deref());
        o.opt_bool_null("enterprise", self.enterprise);
        o.opt_str("credential_last_used_source", self.credential_last_used_source.as_deref());
        o.opt_val(
            "authorization_evidence",
            self.authorization_evidence.as_ref().map(AuthorizationEvidence::to_json),
        );
        o.into_value()
    }
}

impl Serialize for ProviderMetadata {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Provider-neutral evidence retained alongside a blast-radius result.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AuthorizationEvidence {
    /// Automatically attached to new mapping results; absent from older reports.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub assessment: Option<AccessAssessment>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub principal: Option<PrincipalEvidence>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub policies: Vec<PolicyEvidence>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub paths: Vec<AuthorizationPath>,
    /// Roles reachable through the recorded identity paths and the policy grants they add.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub role_impacts: Vec<RoleImpact>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub hierarchy: Vec<HierarchyScope>,
    /// Bounded, read-only API probes used to establish observed access.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub probes: Vec<AccessProbeEvidence>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub limitations: Vec<String>,
}

impl AuthorizationEvidence {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_val("assessment", self.assessment.as_ref().map(AccessAssessment::to_json));
        o.opt_val("principal", self.principal.as_ref().map(PrincipalEvidence::to_json));
        o.nonempty_vals("policies", self.policies.iter().map(PolicyEvidence::to_json).collect());
        o.nonempty_vals("paths", self.paths.iter().map(AuthorizationPath::to_json).collect());
        o.nonempty_vals(
            "role_impacts",
            self.role_impacts.iter().map(RoleImpact::to_json).collect(),
        );
        o.nonempty_vals("hierarchy", self.hierarchy.iter().map(HierarchyScope::to_json).collect());
        o.nonempty_vals("probes", self.probes.iter().map(AccessProbeEvidence::to_json).collect());
        o.nonempty_strs("limitations", &self.limitations);
        o.into_value()
    }
}

impl Serialize for AuthorizationEvidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// One non-mutating API probe and its credential-specific outcome.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AccessProbeEvidence {
    /// Provider API service name, such as `translate.googleapis.com`.
    pub service: String,
    /// Exact read-only method exercised by the probe.
    pub method: String,
    /// `accepted`, `restricted`, `invalid`, or `inconclusive`.
    pub status: String,
    /// HTTP status returned by the provider, if a response was received.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub http_status: Option<u16>,
    /// Stable provider reason code or a redacted transport classification.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub reason: Option<String>,
    /// Region in which the method was exercised, when the API is regional.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub region: Option<String>,
    /// Resource ARN or identifier targeted by this method, when applicable.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub resource: Option<String>,
    /// Allowlisted provider status fields; never response bodies or error messages.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "BTreeMap::is_empty"))]
    pub attributes: BTreeMap<String, String>,
}

impl AccessProbeEvidence {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("service", &self.service);
        o.str("method", &self.method);
        o.str("status", &self.status);
        o.opt_u64("http_status", self.http_status.map(u64::from));
        o.opt_str("reason", self.reason.as_deref());
        o.opt_str("region", self.region.as_deref());
        o.opt_str("resource", self.resource.as_deref());
        o.nonempty_str_map("attributes", &self.attributes);
        o.into_value()
    }
}

impl Serialize for AccessProbeEvidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Permissions and resource scopes added by a role reachable through an identity transition.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct RoleImpact {
    /// Optional identity reached before this role applies, such as an impersonated service account.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub target: Option<String>,
    /// Stable provider identifier for the role, such as an AWS role ARN.
    pub role: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub name: Option<String>,
    /// Strongest observed path status: `potential`, `conditional`, or `trust_only`.
    pub status: String,
    /// Hop count for the summarized strongest path status.
    pub hop_count: usize,
    /// Effective role permissions summarized from the visible identity policies.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub permissions: Vec<String>,
    /// Statement-level permission/resource pairs retained without flattening their scope.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub grants: Vec<AuthorizationGrant>,
}

impl RoleImpact {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_str("target", self.target.as_deref());
        o.str("role", &self.role);
        o.opt_str("name", self.name.as_deref());
        o.str("status", &self.status);
        o.usize("hop_count", self.hop_count);
        o.nonempty_strs("permissions", &self.permissions);
        o.nonempty_vals("grants", self.grants.iter().map(AuthorizationGrant::to_json).collect());
        o.into_value()
    }
}

impl Serialize for RoleImpact {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// One policy grant that contributes to a reachable role's blast radius.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AuthorizationGrant {
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub permissions: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub excluded_permissions: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub resources: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub excluded_resources: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub condition_keys: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub evidence: Vec<String>,
}

impl AuthorizationGrant {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.nonempty_strs("permissions", &self.permissions);
        o.nonempty_strs("excluded_permissions", &self.excluded_permissions);
        o.nonempty_strs("resources", &self.resources);
        o.nonempty_strs("excluded_resources", &self.excluded_resources);
        o.nonempty_strs("condition_keys", &self.condition_keys);
        o.nonempty_strs("evidence", &self.evidence);
        o.into_value()
    }
}

impl Serialize for AuthorizationGrant {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Metadata resolved for the credential's effective principal.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct PrincipalEvidence {
    pub id: String,
    pub kind: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub canonical_id: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub name: Option<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub groups: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "BTreeMap::is_empty"))]
    pub tags: BTreeMap<String, String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "BTreeMap::is_empty"))]
    pub attributes: BTreeMap<String, String>,
}

impl PrincipalEvidence {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("id", &self.id);
        o.str("kind", &self.kind);
        o.opt_str("canonical_id", self.canonical_id.as_deref());
        o.opt_str("name", self.name.as_deref());
        o.nonempty_strs("groups", &self.groups);
        o.nonempty_str_map("tags", &self.tags);
        o.nonempty_str_map("attributes", &self.attributes);
        o.into_value()
    }
}

impl Serialize for PrincipalEvidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// One policy document or binding and the entity through which it applies.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct PolicyEvidence {
    pub id: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub name: Option<String>,
    pub kind: String,
    pub attached_to: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub attached_via: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub scope: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub version: Option<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub statements: Vec<AuthorizationStatement>,
}

impl PolicyEvidence {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("id", &self.id);
        o.opt_str("name", self.name.as_deref());
        o.str("kind", &self.kind);
        o.str("attached_to", &self.attached_to);
        o.opt_str("attached_via", self.attached_via.as_deref());
        o.opt_str("scope", self.scope.as_deref());
        o.opt_str("version", self.version.as_deref());
        o.nonempty_vals(
            "statements",
            self.statements.iter().map(AuthorizationStatement::to_json).collect(),
        );
        o.into_value()
    }
}

impl Serialize for PolicyEvidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// A normalized, redacted authorization-policy statement.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AuthorizationStatement {
    pub id: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub sid: Option<String>,
    pub effect: String,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub actions: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub not_actions: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub resources: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub not_resources: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub principals: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub not_principals: Vec<String>,
    /// Condition operator and key names. Values are intentionally not retained in reports.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub condition_keys: Vec<String>,
}

impl AuthorizationStatement {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("id", &self.id);
        o.opt_str("sid", self.sid.as_deref());
        o.str("effect", &self.effect);
        o.nonempty_strs("actions", &self.actions);
        o.nonempty_strs("not_actions", &self.not_actions);
        o.nonempty_strs("resources", &self.resources);
        o.nonempty_strs("not_resources", &self.not_resources);
        o.nonempty_strs("principals", &self.principals);
        o.nonempty_strs("not_principals", &self.not_principals);
        o.nonempty_strs("condition_keys", &self.condition_keys);
        o.into_value()
    }
}

impl Serialize for AuthorizationStatement {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// An inbound or outbound authorization-capability path involving the credential identity.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AuthorizationPath {
    /// Direction relative to the credential identity: `outbound` or `inbound`.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub direction: Option<String>,
    pub status: String,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub hops: Vec<AuthorizationHop>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub evidence: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub conditions: Vec<String>,
}

impl AuthorizationPath {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_str("direction", self.direction.as_deref());
        o.str("status", &self.status);
        o.nonempty_vals("hops", self.hops.iter().map(AuthorizationHop::to_json).collect());
        o.nonempty_strs("evidence", &self.evidence);
        o.nonempty_strs("conditions", &self.conditions);
        o.into_value()
    }
}

impl Serialize for AuthorizationPath {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// One relationship in an authorization path.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AuthorizationHop {
    pub from: String,
    pub to: String,
    pub relationship: String,
}

impl AuthorizationHop {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("from", &self.from);
        o.str("to", &self.to);
        o.str("relationship", &self.relationship);
        o.into_value()
    }
}

impl Serialize for AuthorizationHop {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// One visible scope in a provider's resource hierarchy.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct HierarchyScope {
    pub kind: String,
    pub id: String,
}

impl HierarchyScope {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("kind", &self.kind);
        o.str("id", &self.id);
        o.into_value()
    }
}

impl Serialize for HierarchyScope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Map a batch of credentials to their effective identities, including risk and coverage assessments.
pub fn map_requests(requests: Vec<AccessMapRequest>) -> Vec<AccessMapResult> {
    map_request_attempts(requests).into_iter().map(|attempt| attempt.result).collect()
}

/// Map a batch of credentials while preserving whether each provider request succeeded.
pub(crate) fn map_request_attempts(requests: Vec<AccessMapRequest>) -> Vec<AccessMapAttempt> {
    map_request_attempts_with_options(requests, &BlastRadiusOptions::default(), Timestamp::now())
}

pub(crate) fn map_request_attempts_with_options(
    requests: Vec<AccessMapRequest>,
    options: &BlastRadiusOptions,
    activity_before: Timestamp,
) -> Vec<AccessMapAttempt> {
    let mut results = Vec::new();

    for request in requests {
        let (mut attempt, fp) =
            dispatch_access_map_request(request, options.clone(), activity_before, None, None);

        attempt.result.fingerprint = Some(fp);
        retain_prior_credential_activity(&mut attempt.result, activity_before);
        assessment::attach(&mut attempt.result);
        results.push(attempt);
    }

    results
}

/// Map deduplicated scan credentials while preserving every finding occurrence and whether
/// identity mapping actually succeeded. Scan alerting uses this correlation metadata independently
/// of the result's risk and coverage assessment.
pub(crate) fn map_collected_requests_with_options(
    requests: Vec<CollectedAccessMapRequest>,
    options: &BlastRadiusOptions,
    activity_before: Timestamp,
) -> Vec<ScanAccessMapResult> {
    let mut results = Vec::with_capacity(requests.len());

    for collected in requests {
        let (mut attempt, primary_fingerprint) = dispatch_access_map_request(
            collected.request,
            options.clone(),
            activity_before,
            collected.fastly_activity,
            collected.betterleaks_evidence,
        );
        let mut finding_fingerprints = collected.finding_fingerprints;
        finding_fingerprints.push(primary_fingerprint);
        kingfisher_core::sort_dedup(&mut finding_fingerprints);
        attempt.result.fingerprint = finding_fingerprints.first().cloned();
        retain_prior_credential_activity(&mut attempt.result, activity_before);
        assessment::attach(&mut attempt.result);
        results.push(ScanAccessMapResult {
            result: attempt.result,
            finding_fingerprints,
            mapping_succeeded: attempt.succeeded,
        });
    }

    results
}

fn retain_prior_credential_activity(result: &mut AccessMapResult, cutoff: Timestamp) {
    let Some(details) = result.token_details.as_mut() else {
        return;
    };
    let Some(last_used) = details.last_used_at.as_deref() else {
        return;
    };
    // Google Cloud's date-only activity window starts at 07:00 UTC. A bucket still
    // open at scan start, like a timestamp in the same second, can include this scan.
    let predates_scan = crate::util::parse_rfc3339_timestamp(last_used)
        .is_some_and(|date| date.as_second() < cutoff.as_second())
        || kingfisher_core::time_fmt::parse_yyyy_mm_dd(last_used).is_some_and(|(y, m, d)| {
            let (cy, cm, cd, _, _, _, _) =
                kingfisher_core::time_fmt::civil_from_unix_secs(cutoff.as_second() - 7 * 3_600);
            (y, m, d) < (cy, cm, cd)
        });
    if !predates_scan {
        details.last_used_at = None;
        if let Some(metadata) = result.provider_metadata.as_mut() {
            metadata.credential_last_used_source = None;
        }
    }
}

fn finish_mapping(
    result: Result<AccessMapResult>,
    cloud: &str,
    identity_label: &str,
) -> AccessMapAttempt {
    match result {
        Ok(result) => AccessMapAttempt { result, succeeded: true },
        Err(err) => AccessMapAttempt {
            result: build_failed_result(cloud, identity_label, err),
            succeeded: false,
        },
    }
}

#[inline(never)]
fn dispatch_access_map_request(
    request: AccessMapRequest,
    options: BlastRadiusOptions,
    activity_before: Timestamp,
    fastly_activity: Option<FastlyValidationActivity>,
    betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
) -> (AccessMapAttempt, String) {
    let fingerprint = request.finding_fingerprint().to_owned();
    let (cloud, identity_label) = request_metadata(&request);
    let identity_label = identity_label.unwrap_or("token").to_owned();
    let result = run_access_map_request(
        request,
        options,
        activity_before,
        fastly_activity,
        betterleaks_evidence,
    );
    let mapped = finish_mapping(result, cloud, &identity_label);
    (mapped, fingerprint)
}

#[inline(never)]
fn request_metadata(request: &AccessMapRequest) -> (&'static str, Option<&str>) {
    match request {
        AccessMapRequest::Betterleaks(_) => ("betterleaks", Some("credential")),
        AccessMapRequest::Aws { access_key, .. } => ("aws", Some(access_key.as_str())),
        AccessMapRequest::Gcp { .. } => ("gcp", Some("service_account")),
        AccessMapRequest::GcpApiKey { .. } => ("gcp", Some("api_key")),
        AccessMapRequest::Azure { .. } => ("azure", Some("credential")),
        AccessMapRequest::AzureDevops { .. } => ("azure_devops", Some("pat")),
        AccessMapRequest::Github { .. } => ("github", None),
        AccessMapRequest::GithubAt { .. } => ("github", Some("credential")),
        AccessMapRequest::Gitlab { .. } => ("gitlab", None),
        AccessMapRequest::GitlabAt { .. } => ("gitlab", Some("credential")),
        AccessMapRequest::Slack { .. } => ("slack", None),
        AccessMapRequest::Postgres { .. } => ("postgres", Some("uri")),
        AccessMapRequest::MongoDB { .. } => ("mongodb", Some("uri")),
        AccessMapRequest::HuggingFace { .. } => ("huggingface", None),
        AccessMapRequest::Gitea { .. } => ("gitea", None),
        AccessMapRequest::GiteaAt { .. } => ("gitea", Some("credential")),
        AccessMapRequest::Bitbucket { .. } => ("bitbucket", None),
        AccessMapRequest::Buildkite { .. } => ("buildkite", None),
        AccessMapRequest::Harness { .. } => ("harness", None),
        AccessMapRequest::OpenAI { .. } => ("openai", None),
        AccessMapRequest::Anthropic { .. } => ("anthropic", None),
        AccessMapRequest::Salesforce { .. } => ("salesforce", None),
        AccessMapRequest::WeightsAndBiases { .. } => ("weightsandbiases", None),
        AccessMapRequest::MicrosoftTeams { .. } => ("microsoft_teams", Some("webhook")),
        AccessMapRequest::Airtable { .. } => ("airtable", None),
        AccessMapRequest::Alibaba { access_key, .. } => ("alibaba", Some(access_key.as_str())),
        AccessMapRequest::CircleCI { .. } => ("circleci", None),
        AccessMapRequest::DigitalOcean { .. } => ("digitalocean", None),
        AccessMapRequest::Fastly { .. } => ("fastly", None),
        AccessMapRequest::HubSpot { .. } => ("hubspot", None),
        AccessMapRequest::IbmCloud { .. } => ("ibm_cloud", None),
        AccessMapRequest::SendGrid { .. } => ("sendgrid", None),
        AccessMapRequest::Sendinblue { .. } => ("sendinblue", None),
        AccessMapRequest::Stripe { .. } => ("stripe", None),
        AccessMapRequest::Terraform { .. } => ("terraform", None),
        AccessMapRequest::Square { .. } => ("square", None),
        AccessMapRequest::Jira { .. } => ("jira", None),
        AccessMapRequest::MySQL { .. } => ("mysql", Some("uri")),
        AccessMapRequest::Algolia { app_id, .. } => ("algolia", Some(app_id.as_str())),
        AccessMapRequest::Auth0 { client_id, .. } => ("auth0", Some(client_id.as_str())),
        AccessMapRequest::PayPal { client_id, .. } => ("paypal", Some(client_id.as_str())),
        AccessMapRequest::Plaid { client_id, .. } => ("plaid", Some(client_id.as_str())),
        AccessMapRequest::Shopify { subdomain, .. } => ("shopify", Some(subdomain.as_str())),
        AccessMapRequest::Zendesk { subdomain, .. } => ("zendesk", Some(subdomain.as_str())),
        AccessMapRequest::Artifactory { .. } => ("artifactory", None),
        AccessMapRequest::Xray { .. } => ("jfrog_xray", None),
        AccessMapRequest::Monday { .. } => ("monday", None),
        AccessMapRequest::Asana { .. } => ("asana", None),
        AccessMapRequest::Pinecone { .. } => ("pinecone", None),
    }
}

#[inline(never)]
fn map_betterleaks_token(rule_id: &str, token: &str) -> Result<AccessMapResult> {
    betterleaks::map_builtin_rule(rule_id, token, &[], false)
}

#[inline(never)]
fn run_access_map_request(
    request: AccessMapRequest,
    options: BlastRadiusOptions,
    activity_before: Timestamp,
    fastly_activity: Option<FastlyValidationActivity>,
    betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
) -> Result<AccessMapResult> {
    match request {
        AccessMapRequest::Betterleaks(req) => {
            betterleaks::map_access_with_evidence(*req, betterleaks_evidence)
        }
        AccessMapRequest::Aws { access_key, secret_key, session_token, .. } => {
            aws::map_access_with_credentials_and_options(
                &access_key,
                &secret_key,
                session_token.as_deref(),
                &options,
            )
        }
        AccessMapRequest::Gcp { credential_json, .. } => {
            gcp::map_access_from_json_with_options(&credential_json, &options)
        }
        AccessMapRequest::GcpApiKey { api_key, .. } => gcp::map_access_from_api_key(&api_key),
        AccessMapRequest::Azure { credential_json, containers, .. } => {
            azure::map_access_from_json_before(
                &credential_json,
                containers.as_deref(),
                activity_before,
            )
        }
        AccessMapRequest::AzureDevops { token, organization, .. } => {
            azure_devops::map_access_from_token(&token, &organization)
        }
        AccessMapRequest::Github { token, .. } => {
            github::map_access_from_token_before(&token, activity_before)
        }
        AccessMapRequest::GithubAt { token, api_endpoint, .. } => {
            github::map_access_from_token_at_before(&token, &api_endpoint, activity_before)
        }
        AccessMapRequest::Gitlab { token, .. } => {
            gitlab::map_access_from_token_before(&token, activity_before)
        }
        AccessMapRequest::GitlabAt { token, api_endpoint, .. } => {
            gitlab::map_access_from_token_at_before(&token, &api_endpoint, activity_before)
        }
        AccessMapRequest::Slack { token, .. } => {
            map_betterleaks_token(slack_builtin_rule_id(&token), &token)
        }
        AccessMapRequest::Postgres { uri, lax_tls, allow_internal_ips, .. } => {
            postgres::map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips)
        }
        AccessMapRequest::MongoDB { uri, lax_tls, allow_internal_ips, .. } => {
            mongodb::map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips)
        }
        AccessMapRequest::HuggingFace { token, .. } => {
            map_betterleaks_token("betterleaks.huggingface-access-token", &token)
        }
        AccessMapRequest::Gitea { token, .. } => gitea::map_access_from_token(&token),
        AccessMapRequest::GiteaAt { token, api_endpoint, .. } => {
            gitea::map_access_from_token_at(&token, &api_endpoint)
        }
        AccessMapRequest::Bitbucket { token, .. } => bitbucket::map_access_from_token(&token),
        AccessMapRequest::Buildkite { token, .. } => {
            buildkite::map_access_from_token_before(&token, activity_before)
        }
        AccessMapRequest::Harness { token, .. } => {
            map_betterleaks_token("betterleaks.harness-api-key", &token)
        }
        AccessMapRequest::OpenAI { token, .. } => openai::map_access_from_token(&token),
        AccessMapRequest::Anthropic { token, .. } => anthropic::map_access_from_token(&token),
        AccessMapRequest::Salesforce { token, instance, .. } => {
            salesforce::map_access_from_token_and_instance(&token, &instance)
        }
        AccessMapRequest::WeightsAndBiases { token, .. } => {
            map_betterleaks_token(wandb_builtin_rule_id(&token), &token)
        }
        AccessMapRequest::MicrosoftTeams { webhook_url, .. } => {
            microsoft_teams::map_access_from_webhook_url(&webhook_url)
        }
        AccessMapRequest::Airtable { token, .. } => {
            map_betterleaks_token("betterleaks.airtable-personnal-access-token", &token)
        }
        AccessMapRequest::Alibaba { access_key, secret_key, session_token, .. } => {
            alibaba::map_access_with_credentials(&access_key, &secret_key, session_token.as_deref())
        }
        AccessMapRequest::CircleCI { token, .. } => circleci::map_access_from_token(&token),
        AccessMapRequest::DigitalOcean { token, .. } => digitalocean::map_access_from_token(&token),
        AccessMapRequest::Fastly { token, .. } => {
            fastly::map_access_from_token_with_activity(&token, fastly_activity)
        }
        AccessMapRequest::HubSpot { token, .. } => hubspot::map_access_from_token(&token),
        AccessMapRequest::IbmCloud { token, .. } => ibm_cloud::map_access_from_token(&token),
        AccessMapRequest::SendGrid { token, .. } => {
            map_betterleaks_token("betterleaks.sendgrid-api-token", &token)
        }
        AccessMapRequest::Sendinblue { token, .. } => sendinblue::map_access_from_token(&token),
        AccessMapRequest::Stripe { token, .. } => stripe::map_access_from_token(&token),
        AccessMapRequest::Terraform { token, .. } => terraform::map_access_from_token(&token),
        AccessMapRequest::Square { token, .. } => {
            map_betterleaks_token("betterleaks.square-access-token", &token)
        }
        AccessMapRequest::Jira { token, base_url, allow_internal_ips, .. } => {
            jira::map_access_from_token_and_url_with_policy(&token, &base_url, allow_internal_ips)
        }
        AccessMapRequest::MySQL { uri, lax_tls, allow_internal_ips, .. } => {
            mysql::map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips)
        }
        AccessMapRequest::Algolia { app_id, api_key, .. } => {
            map_algolia_credentials_via_betterleaks(&app_id, &api_key, false)
        }
        AccessMapRequest::Auth0 {
            client_id, client_secret, domain, allow_internal_ips, ..
        } => auth0::map_access_from_credentials_with_policy(
            &client_id,
            &client_secret,
            &domain,
            allow_internal_ips,
        ),
        AccessMapRequest::PayPal { client_id, client_secret, .. } => {
            map_paypal_credentials_via_betterleaks(&client_id, &client_secret, false)
        }
        AccessMapRequest::Plaid { client_id, secret, .. } => {
            plaid::map_access_from_credentials(&client_id, &secret)
        }
        AccessMapRequest::Shopify { token, subdomain, .. } => {
            shopify::map_access_from_token_and_subdomain(&token, &subdomain)
        }
        AccessMapRequest::Zendesk { token, subdomain, .. } => {
            zendesk::map_access_from_token_and_subdomain(&token, &subdomain)
        }
        AccessMapRequest::Artifactory { token, base_url, allow_internal_ips, .. } => match base_url
        {
            Some(url) => artifactory::map_access_from_token_and_url_with_policy(
                &token,
                &url,
                allow_internal_ips,
            ),
            None => artifactory::map_access_from_token(&token),
        },
        AccessMapRequest::Xray { token, base_url, allow_internal_ips, .. } => match base_url {
            Some(url) => {
                xray::map_access_from_token_and_url_with_policy(&token, &url, allow_internal_ips)
            }
            None => xray::map_access_from_token(&token),
        },
        AccessMapRequest::Monday { token, .. } => monday::map_access_from_token(&token),
        AccessMapRequest::Asana { token, .. } => asana::map_access_from_token(&token),
        AccessMapRequest::Pinecone { token, .. } => pinecone::map_access_from_token(&token),
    }
}

/// Write HTML/JSON outputs for a collection of identity map results.
pub fn write_reports(results: &[AccessMapResult], html_out: &std::path::Path) -> Result<()> {
    report::generate_html_report_multi(results, html_out)?;
    Ok(())
}

/// Map a provider credential without writing its result to an output stream.
pub fn map_credential(args: &AccessMapArgs) -> Result<AccessMapResult> {
    map_credential_with_policy(args, crate::cli::global::TlsMode::Strict, false)
}

/// Map a provider credential with explicit TLS and SSRF policy.
pub fn map_credential_with_policy(
    args: &AccessMapArgs,
    tls_mode: crate::cli::global::TlsMode,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let activity_before = Timestamp::now();
    args.analysis.validate()?;
    if args.provider != AccessMapProvider::Aws && !args.analysis.aws_regions.is_empty() {
        anyhow::bail!("--aws-region requires the aws provider in standalone mapping");
    }
    if args.provider != AccessMapProvider::Gcp && !args.analysis.gcp_projects.is_empty() {
        anyhow::bail!("--gcp-project requires the gcp provider in standalone mapping");
    }
    let mut result = dispatch_cli_request(args, activity_before, tls_mode, allow_internal_ips)?;
    retain_prior_credential_activity(&mut result, activity_before);
    assessment::attach(&mut result);
    Ok(result)
}

// -------------------------------------------------------------------------------------------------
// TokenAccessMapper implementations
// -------------------------------------------------------------------------------------------------

/// GitHub access mapper.
pub struct GithubMapper;

impl TokenAccessMapper for GithubMapper {
    fn cloud_name(&self) -> &'static str {
        "github"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        github::map_access_from_token(token)
    }
}

/// GitLab access mapper.
pub struct GitlabMapper;

impl TokenAccessMapper for GitlabMapper {
    fn cloud_name(&self) -> &'static str {
        "gitlab"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        gitlab::map_access_from_token(token)
    }
}

/// Slack access mapper.
pub struct SlackMapper;

impl TokenAccessMapper for SlackMapper {
    fn cloud_name(&self) -> &'static str {
        "slack"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule(slack_builtin_rule_id(token), token, &[], false)
    }
}

/// HuggingFace access mapper.
pub struct HuggingFaceMapper;

impl TokenAccessMapper for HuggingFaceMapper {
    fn cloud_name(&self) -> &'static str {
        "huggingface"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule("betterleaks.huggingface-access-token", token, &[], false)
    }
}

/// Gitea access mapper.
pub struct GiteaMapper;

impl TokenAccessMapper for GiteaMapper {
    fn cloud_name(&self) -> &'static str {
        "gitea"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        gitea::map_access_from_token(token)
    }
}

/// Bitbucket access mapper.
pub struct BitbucketMapper;

impl TokenAccessMapper for BitbucketMapper {
    fn cloud_name(&self) -> &'static str {
        "bitbucket"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        bitbucket::map_access_from_token(token)
    }
}

/// Buildkite access mapper.
pub struct BuildkiteMapper;

impl TokenAccessMapper for BuildkiteMapper {
    fn cloud_name(&self) -> &'static str {
        "buildkite"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        buildkite::map_access_from_token(token)
    }
}

/// Harness access mapper.
pub struct HarnessMapper;

impl TokenAccessMapper for HarnessMapper {
    fn cloud_name(&self) -> &'static str {
        "harness"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule("betterleaks.harness-api-key", token, &[], false)
    }
}

/// OpenAI access mapper.
pub struct OpenAiMapper;

impl TokenAccessMapper for OpenAiMapper {
    fn cloud_name(&self) -> &'static str {
        "openai"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        openai::map_access_from_token(token)
    }
}

/// Anthropic access mapper.
pub struct AnthropicMapper;

impl TokenAccessMapper for AnthropicMapper {
    fn cloud_name(&self) -> &'static str {
        "anthropic"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        anthropic::map_access_from_token(token)
    }
}

/// Weights & Biases access mapper.
pub struct WeightsAndBiasesMapper;

impl TokenAccessMapper for WeightsAndBiasesMapper {
    fn cloud_name(&self) -> &'static str {
        "weightsandbiases"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule(wandb_builtin_rule_id(token), token, &[], false)
    }
}

/// Airtable access mapper.
pub struct AirtableMapper;

impl TokenAccessMapper for AirtableMapper {
    fn cloud_name(&self) -> &'static str {
        "airtable"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule(
            "betterleaks.airtable-personnal-access-token",
            token,
            &[],
            false,
        )
    }
}

/// CircleCI access mapper.
pub struct CircleCiMapper;

impl TokenAccessMapper for CircleCiMapper {
    fn cloud_name(&self) -> &'static str {
        "circleci"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        circleci::map_access_from_token(token)
    }
}

/// DigitalOcean access mapper.
pub struct DigitalOceanMapper;

impl TokenAccessMapper for DigitalOceanMapper {
    fn cloud_name(&self) -> &'static str {
        "digitalocean"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        digitalocean::map_access_from_token(token)
    }
}

/// Fastly access mapper.
pub struct FastlyMapper;

impl TokenAccessMapper for FastlyMapper {
    fn cloud_name(&self) -> &'static str {
        "fastly"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        fastly::map_access_from_token(token)
    }
}

/// HubSpot access mapper.
pub struct HubSpotMapper;

impl TokenAccessMapper for HubSpotMapper {
    fn cloud_name(&self) -> &'static str {
        "hubspot"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        hubspot::map_access_from_token(token)
    }
}

/// IBM Cloud access mapper.
pub struct IbmCloudMapper;

impl TokenAccessMapper for IbmCloudMapper {
    fn cloud_name(&self) -> &'static str {
        "ibm_cloud"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        ibm_cloud::map_access_from_token(token)
    }
}

/// SendGrid access mapper.
pub struct SendGridMapper;

impl TokenAccessMapper for SendGridMapper {
    fn cloud_name(&self) -> &'static str {
        "sendgrid"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule("betterleaks.sendgrid-api-token", token, &[], false)
    }
}

/// Sendinblue (Brevo) access mapper.
pub struct SendinblueMapper;

impl TokenAccessMapper for SendinblueMapper {
    fn cloud_name(&self) -> &'static str {
        "sendinblue"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        sendinblue::map_access_from_token(token)
    }
}

/// Stripe access mapper.
pub struct StripeMapper;

impl TokenAccessMapper for StripeMapper {
    fn cloud_name(&self) -> &'static str {
        "stripe"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        stripe::map_access_from_token(token)
    }
}

/// Terraform Cloud access mapper.
pub struct TerraformMapper;

impl TokenAccessMapper for TerraformMapper {
    fn cloud_name(&self) -> &'static str {
        "terraform"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        terraform::map_access_from_token(token)
    }
}

/// Square access mapper.
pub struct SquareMapper;

impl TokenAccessMapper for SquareMapper {
    fn cloud_name(&self) -> &'static str {
        "square"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        betterleaks::map_builtin_rule("betterleaks.square-access-token", token, &[], false)
    }
}

/// monday.com access mapper.
pub struct MondayMapper;

impl TokenAccessMapper for MondayMapper {
    fn cloud_name(&self) -> &'static str {
        "monday"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        monday::map_access_from_token(token)
    }
}

/// Asana access mapper.
pub struct AsanaMapper;

impl TokenAccessMapper for AsanaMapper {
    fn cloud_name(&self) -> &'static str {
        "asana"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        asana::map_access_from_token(token)
    }
}

/// Pinecone access mapper.
pub struct PineconeMapper;

impl TokenAccessMapper for PineconeMapper {
    fn cloud_name(&self) -> &'static str {
        "pinecone"
    }

    fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        pinecone::map_access_from_token(token)
    }
}

// -------------------------------------------------------------------------------------------------
// Helper functions
// -------------------------------------------------------------------------------------------------

fn slack_builtin_rule_id(token: &str) -> &'static str {
    if token.starts_with("xoxp-") {
        "betterleaks.slack-user-token"
    } else {
        "betterleaks.slack-bot-token"
    }
}

fn wandb_builtin_rule_id(token: &str) -> &'static str {
    if token.starts_with("wandb_v1_") {
        "betterleaks.weights-and-biases-api-key-v1"
    } else {
        "betterleaks.weights-and-biases-api-key"
    }
}

fn map_cli_token_via_betterleaks(
    args: &AccessMapArgs,
    credential_label: &str,
    missing_message: &str,
    rule_id: &str,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let token = read_credential_file(args, credential_label, missing_message)?;
    betterleaks::map_builtin_rule(rule_id, &token, &[], allow_internal_ips)
}

fn map_cli_slack_via_betterleaks(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let token = read_credential_file(
        args,
        "Slack token",
        "Slack access-map requires a file path containing the token",
    )?;
    betterleaks::map_builtin_rule(slack_builtin_rule_id(&token), &token, &[], allow_internal_ips)
}

fn map_cli_wandb_via_betterleaks(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let token = read_credential_file(
        args,
        "Weights & Biases API key",
        "Weights & Biases access-map requires a file path containing the API key",
    )?;
    betterleaks::map_builtin_rule(wandb_builtin_rule_id(&token), &token, &[], allow_internal_ips)
}

fn map_algolia_credentials_via_betterleaks(
    app_id: &str,
    api_key: &str,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let app_id = betterleaks::validate_algolia_app_id(app_id)?;
    betterleaks::map_builtin_rule(
        "betterleaks.algolia-api-key",
        api_key,
        &[("algolia-application-id", app_id.as_str())],
        allow_internal_ips,
    )
}

#[inline(never)]
pub(crate) fn require_json_str<'a>(
    json: &'a serde_json::Value,
    provider: &str,
    field: &str,
) -> Result<&'a str> {
    json.get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("{provider} credential JSON missing '{field}'"))
}

fn map_cli_algolia_via_betterleaks(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = read_credential_file(
        args,
        "Algolia credential file",
        "Algolia access-map requires a credential file with app_id and api_key",
    )?;
    let json = parse_json_value(
        raw.as_bytes(),
        "Algolia credential file must be valid JSON with app_id and api_key",
    )?;
    let app_id = require_json_str(&json, "Algolia", "app_id")?;
    let api_key = require_json_str(&json, "Algolia", "api_key")?;
    map_algolia_credentials_via_betterleaks(app_id, api_key, allow_internal_ips)
}

fn map_paypal_credentials_via_betterleaks(
    client_id: &str,
    client_secret: &str,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    betterleaks::map_builtin_rule(
        "betterleaks.paypal-client-secret.1",
        client_secret,
        &[("paypal-client-id.1", client_id)],
        allow_internal_ips,
    )
}

fn map_cli_paypal_via_betterleaks(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = read_credential_file(
        args,
        "PayPal credential file",
        "PayPal access-map requires a credential file with client_id and client_secret",
    )?;
    let json = parse_json_value(
        raw.as_bytes(),
        "PayPal credential file must be valid JSON with client_id and client_secret",
    )?;
    let client_id = require_json_str(&json, "PayPal", "client_id")?;
    let client_secret = require_json_str(&json, "PayPal", "client_secret")?;
    map_paypal_credentials_via_betterleaks(client_id, client_secret, allow_internal_ips)
}

pub(crate) fn severity_to_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Unknown => "unknown",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

#[inline(never)]
pub(crate) fn read_credential_file(
    args: &AccessMapArgs,
    credential_label: &str,
    missing_message: &str,
) -> Result<String> {
    if let Some(path) = args.credential_path.as_deref() {
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!("Failed to read {credential_label} from {}", path.display())
        })?;
        Ok(raw.trim().to_string())
    } else {
        Err(anyhow::anyhow!("{missing_message}"))
    }
}

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
pub(crate) const MAX_ACCESS_MAP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[inline(never)]
pub(crate) fn build_http_client(
    provider: &str,
    timeout_secs: Option<u64>,
) -> Result<kingfisher_scanner::validation::http_client::Client> {
    let secs = timeout_secs.unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
    kingfisher_scanner::validation::http_client::Client::builder()
        .user_agent(crate::validation::GLOBAL_USER_AGENT.as_str())
        .redirect(kingfisher_scanner::validation::http_client::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(secs))
        .build()
        .with_context(|| format!("Failed to build {provider} HTTP client"))
}

pub(crate) fn is_loopback_http(url: &kingfisher_scanner::validation::http_client::Url) -> bool {
    if url.scheme() != "http" {
        return false;
    }
    match url.host_str().map(|host| host.trim_end_matches('.')) {
        Some(host) if host.eq_ignore_ascii_case("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

/// Validate a customer-hosted HTTPS instance URL before sending credentials to it.
///
/// Requires `https://`, rejects userinfo/query/fragment components, and enforces
/// the SSRF IP policy. Plain `http://` is permitted only for loopback addresses
/// when `allow_internal_ips` is explicitly enabled.
#[inline(never)]
pub(crate) fn validate_https_instance_url(
    provider: &str,
    base_url: &str,
    allow_internal_ips: bool,
) -> Result<kingfisher_scanner::validation::http_client::Url> {
    let trimmed = base_url.trim();
    anyhow::ensure!(!trimmed.is_empty(), "{provider} instance URL must not be empty");
    let url = kingfisher_scanner::validation::http_client::Url::parse(trimmed)
        .with_context(|| format!("Invalid {provider} instance URL"))?;
    anyhow::ensure!(
        url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Invalid {provider} instance URL"
    );
    let scheme_allowed = url.scheme() == "https" || (allow_internal_ips && is_loopback_http(&url));
    anyhow::ensure!(scheme_allowed, "{provider} instance URL must use https://");
    kingfisher_scanner::validation::check_url_resolvable_sync(&url, allow_internal_ips)
        .map_err(|err| anyhow::anyhow!("Blocked {provider} instance URL: {err}"))?;
    Ok(url)
}

/// Build an SSRF-enforcing, redirect-disabled, timeout-bounded HTTP client.
#[inline(never)]
pub(crate) fn build_ssrf_http_client(
    provider: &str,
    timeout_secs: Option<u64>,
    allow_internal_ips: bool,
    loopback_http: bool,
) -> Result<kingfisher_scanner::validation::http_client::Client> {
    let secs = timeout_secs.unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
    let mut builder = kingfisher_scanner::validation::http_client::Client::builder()
        .user_agent(crate::validation::GLOBAL_USER_AGENT.as_str())
        .redirect(kingfisher_scanner::validation::http_client::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(secs));
    if !allow_internal_ips {
        builder = builder.dns_resolver(std::sync::Arc::new(
            kingfisher_scanner::validation::SsrfSafeResolver::new(false),
        ));
    }
    if loopback_http {
        builder = builder.no_proxy();
    }
    builder.build().with_context(|| format!("Failed to build {provider} HTTP client"))
}

/// Stream a response body up to `max_bytes`, failing cleanly if exceeded.
#[inline(never)]
pub(crate) fn read_bounded_response_bytes(
    mut resp: kingfisher_scanner::validation::http_client::Response,
    max_bytes: usize,
    err_context: &str,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        anyhow::bail!("{err_context}: response body ({len} bytes) exceeds {max_bytes}-byte limit");
    }
    let cap = resp.content_length().map(|l| (l as usize).min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    while let Some(chunk) = resp.chunk().with_context(|| err_context.to_string())? {
        if chunk.len() > max_bytes.saturating_sub(buf.len()) {
            anyhow::bail!("{err_context}: response body exceeds {max_bytes}-byte limit");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[inline(never)]
pub(crate) fn send_for_bytes(
    req: kingfisher_scanner::validation::http_client::RequestBuilder,
    err_context: &str,
) -> Result<(
    kingfisher_scanner::validation::http_client::StatusCode,
    kingfisher_scanner::validation::http_client::HeaderMap,
    Vec<u8>,
)> {
    let resp = req.send().with_context(|| err_context.to_string())?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = read_bounded_response_bytes(resp, MAX_ACCESS_MAP_RESPONSE_BYTES, err_context)?;
    Ok((status, headers, body))
}

#[inline(never)]
pub(crate) fn bearer_get_bytes(
    client: &kingfisher_scanner::validation::http_client::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    status_err: &str,
) -> Result<Vec<u8>> {
    let req = client
        .get(url)
        .header(
            kingfisher_scanner::validation::http_client::header::AUTHORIZATION,
            format!("Bearer {token}"),
        )
        .header(kingfisher_scanner::validation::http_client::header::ACCEPT, "application/json");
    let (status, _, body) = send_for_bytes(req, fetch_err)?;
    if !status.is_success() {
        return Err(anyhow::anyhow!("{status_err} HTTP {status}"));
    }
    Ok(body)
}

#[inline(never)]
pub(crate) fn bearer_get_optional_bytes(
    client: &kingfisher_scanner::validation::http_client::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    warn_prefix: &str,
) -> Result<Option<Vec<u8>>> {
    let req = client
        .get(url)
        .header(
            kingfisher_scanner::validation::http_client::header::AUTHORIZATION,
            format!("Bearer {token}"),
        )
        .header(kingfisher_scanner::validation::http_client::header::ACCEPT, "application/json");
    let (status, _, body) = send_for_bytes(req, fetch_err)?;
    if !status.is_success() {
        log::warn!("{warn_prefix} HTTP {status}");
        return Ok(None);
    }
    Ok(Some(body))
}

#[inline(never)]
pub(crate) fn parse_json_value(bytes: &[u8], err_context: &str) -> Result<serde_json::Value> {
    serde_json::from_slice(bytes).with_context(|| err_context.to_string())
}

#[inline(never)]
pub(crate) fn send_for_json(
    req: kingfisher_scanner::validation::http_client::RequestBuilder,
    fetch_err: &str,
    status_err: &str,
    parse_err: &str,
) -> Result<serde_json::Value> {
    let (status, _, body) = send_for_bytes(req, fetch_err)?;
    if !status.is_success() {
        return Err(anyhow::anyhow!("{status_err} HTTP {status}"));
    }
    parse_json_value(&body, parse_err)
}

#[inline(never)]
pub(crate) fn bearer_get_json(
    client: &kingfisher_scanner::validation::http_client::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    status_err: &str,
    parse_err: &str,
) -> Result<serde_json::Value> {
    let body = bearer_get_bytes(client, url, token, fetch_err, status_err)?;
    parse_json_value(&body, parse_err)
}

#[inline(never)]
pub(crate) fn bearer_get_optional_json(
    client: &kingfisher_scanner::validation::http_client::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    warn_prefix: &str,
    parse_err: &str,
) -> Result<Option<serde_json::Value>> {
    let Some(body) = bearer_get_optional_bytes(client, url, token, fetch_err, warn_prefix)? else {
        return Ok(None);
    };
    parse_json_value(&body, parse_err).map(Some)
}

pub(crate) fn json_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(serde_json::Value::as_str)
}

pub(crate) fn json_string(v: &serde_json::Value, key: &str) -> Option<String> {
    json_str(v, key).map(str::to_owned)
}

pub(crate) fn json_bool(v: &serde_json::Value, key: &str) -> Option<bool> {
    v.get(key).and_then(serde_json::Value::as_bool)
}

pub(crate) fn json_u64(v: &serde_json::Value, key: &str) -> Option<u64> {
    v.get(key).and_then(serde_json::Value::as_u64)
}

pub(crate) fn json_i64(v: &serde_json::Value, key: &str) -> Option<i64> {
    v.get(key).and_then(serde_json::Value::as_i64)
}

pub(crate) fn json_array<'a>(v: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    v.get(key).and_then(serde_json::Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

pub(crate) fn json_string_vec(v: &serde_json::Value, key: &str) -> Vec<String> {
    json_array(v, key).iter().filter_map(serde_json::Value::as_str).map(str::to_owned).collect()
}

fn build_failed_result(cloud: &str, identity_label: &str, err: anyhow::Error) -> AccessMapResult {
    AccessMapResult {
        cloud: cloud.to_string(),
        identity: AccessSummary {
            id: identity_label.to_string(),
            access_type: "unknown".into(),
            project: None,
            tenant: None,
            account_id: None,
        },
        roles: Vec::new(),
        permissions: PermissionSummary::default(),
        resources: vec![build_default_resource(None, Severity::Medium)],
        severity: Severity::Medium,
        recommendations: build_recommendations(Severity::Medium),
        risk_notes: vec![format!("Identity mapping failed: {err}")],
        token_details: None,
        provider_metadata: None,
        fingerprint: None,
    }
}

pub(crate) fn build_default_resource(
    project_id: Option<&str>,
    severity: Severity,
) -> ResourceExposure {
    ResourceExposure {
        resource_type: "project".into(),
        name: project_id.unwrap_or_default().into(),
        permissions: Vec::new(),
        risk: severity_to_str(severity).to_string(),
        reason: "Project containing the provided credential".into(),
    }
}

pub(crate) fn build_default_account_resource(
    account_id: Option<&str>,
    severity: Severity,
) -> ResourceExposure {
    ResourceExposure {
        resource_type: "account".into(),
        name: account_id.unwrap_or_default().into(),
        permissions: Vec::new(),
        risk: severity_to_str(severity).to_string(),
        reason: "AWS account linked to the provided credential".into(),
    }
}

pub(crate) fn build_recommendations(severity: Severity) -> Vec<String> {
    let mut recs = vec![
        "Rotate the credential and audit recent usage".to_string(),
        "Apply the principle of least privilege to attached roles".to_string(),
    ];

    match severity {
        Severity::Critical | Severity::High => {
            recs.push("Investigate blast radius and revoke unused bindings".to_string())
        }
        Severity::Medium => {
            recs.push("Review write-level permissions and tighten scopes".to_string())
        }
        Severity::Unknown => {
            recs.push("Establish credential permissions before assessing blast radius".into())
        }
        Severity::Low => recs.push("Maintain monitoring for anomalous access".to_string()),
    }

    recs
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEAMS_WEBHOOK: &str = "https://example.webhook.office.com/webhookb2/webhook-id@tenant-id/IncomingWebhook/secret-token/channel-id";

    #[test]
    fn activity_must_predate_the_scan_at_its_reported_precision() {
        let cutoff = "2026-01-02T02:03:04.500Z".parse::<Timestamp>().unwrap();
        let mut result = build_failed_result("example", "fixture", anyhow::anyhow!("fixture"));
        for (timestamp, retained) in [
            ("2026-01-02T03:03:03+01:00", true),
            ("2026-01-02T02:03:04Z", false),
            ("2026-01-02T02:03:05Z", false),
            ("2025-12-31", true),
            ("2026-01-01", false),
            ("2026-01-02", false),
        ] {
            result.token_details = Some(AccessTokenDetails {
                last_used_at: Some(timestamp.into()),
                ..Default::default()
            });
            result.provider_metadata = Some(ProviderMetadata {
                credential_last_used_source: Some("Fixture source".into()),
                version: Some("1.0".into()),
                ..Default::default()
            });
            retain_prior_credential_activity(&mut result, cutoff);
            let details = result.token_details.as_ref().unwrap();
            let metadata = result.provider_metadata.as_ref().unwrap();
            assert_eq!(details.last_used_at.as_deref(), retained.then_some(timestamp));
            assert_eq!(metadata.credential_last_used_source.is_some(), retained);
            assert_eq!(metadata.version.as_deref(), Some("1.0"));
        }
    }

    #[test]
    fn batch_mapping_automatically_assesses_without_changing_provider_fields() {
        let original = microsoft_teams::map_access_from_webhook_url(TEAMS_WEBHOOK).unwrap();
        let results = map_requests(vec![AccessMapRequest::MicrosoftTeams {
            webhook_url: TEAMS_WEBHOOK.into(),
            fingerprint: "finding".into(),
        }]);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].fingerprint.as_deref(), Some("finding"));
        let original = serde_json::to_value(original).unwrap();
        let mapped = serde_json::to_value(&results[0]).unwrap();
        for field in [
            "cloud",
            "identity",
            "roles",
            "permissions",
            "resources",
            "severity",
            "recommendations",
            "risk_notes",
            "token_details",
        ] {
            assert_eq!(mapped[field], original[field], "{field}");
        }
        assert_eq!(
            mapped["provider_metadata"]["authorization_evidence"]["assessment"]["schema_version"],
            1
        );
    }

    #[test]
    fn scan_assessments_preserve_mapping_outcomes_and_finding_links() {
        let requests = [TEAMS_WEBHOOK, "invalid-webhook"]
            .into_iter()
            .map(|webhook_url| CollectedAccessMapRequest {
                request: AccessMapRequest::MicrosoftTeams {
                    webhook_url: webhook_url.into(),
                    fingerprint: "finding-b".into(),
                },
                finding_fingerprints: vec!["finding-a".into(), "finding-a".into()],
                fastly_activity: None,
                betterleaks_evidence: None,
            })
            .collect();
        let results = map_collected_requests_with_options(
            requests,
            &BlastRadiusOptions::default(),
            Timestamp::now(),
        );

        assert_eq!(results.len(), 2);
        for (index, mapped) in results.iter().enumerate() {
            assert_eq!(mapped.mapping_succeeded, index == 0);
            assert_eq!(mapped.finding_fingerprints, ["finding-a", "finding-b"]);
            assert_eq!(mapped.result.fingerprint.as_deref(), Some("finding-a"));
            let assessment = mapped
                .result
                .provider_metadata
                .as_ref()
                .and_then(|metadata| metadata.authorization_evidence.as_ref())
                .and_then(|evidence| evidence.assessment.as_ref())
                .expect("successful and failed mappings should include an assessment");
            assert_eq!(assessment.schema_version, 1);
            if !mapped.mapping_succeeded {
                assert_eq!(assessment.coverage, "unknown");
                assert_eq!(assessment.capability_risk, "unknown");
            }
        }
    }

    #[test]
    fn standalone_mapping_automatically_includes_assessment() {
        let directory = tempfile::tempdir().unwrap();
        let credential_path = directory.path().join("webhook.txt");
        std::fs::write(&credential_path, TEAMS_WEBHOOK).unwrap();
        let args = AccessMapArgs {
            provider: AccessMapProvider::Microsoftteams,
            credential_path: Some(credential_path),
            analysis: BlastRadiusOptions::default(),
            output_args: crate::cli::commands::access_map::AccessMapOutputArgs {
                output: None,
                format: AccessMapOutputFormat::Json,
            },
        };

        let result = map_credential(&args).unwrap();
        let assessment = result
            .provider_metadata
            .as_ref()
            .and_then(|metadata| metadata.authorization_evidence.as_ref())
            .and_then(|evidence| evidence.assessment.as_ref())
            .expect("standalone mapping should include an assessment without extra options");
        assert_eq!(assessment.schema_version, 1);
    }

    #[test]
    fn provider_metadata_omits_empty_authorization_evidence() {
        let metadata = ProviderMetadata::default();
        let json = serde_json::to_value(metadata).unwrap();

        assert!(json.get("authorization_evidence").is_none());
    }

    #[test]
    fn authorization_evidence_serializes_ordered_identity_path() {
        let metadata = ProviderMetadata {
            authorization_evidence: Some(AuthorizationEvidence {
                paths: vec![AuthorizationPath {
                    direction: Some("outbound".into()),
                    status: "potential".into(),
                    hops: vec![
                        AuthorizationHop {
                            from: "source".into(),
                            to: "intermediate".into(),
                            relationship: "can_assume_role".into(),
                        },
                        AuthorizationHop {
                            from: "intermediate".into(),
                            to: "target".into(),
                            relationship: "can_assume_role".into(),
                        },
                    ],
                    evidence: vec!["policy#allow".into()],
                    conditions: Vec::new(),
                }],
                role_impacts: vec![RoleImpact {
                    target: Some("intermediate".into()),
                    role: "target".into(),
                    name: Some("TargetRole".into()),
                    status: "potential".into(),
                    hop_count: 2,
                    permissions: vec!["s3.getobject".into()],
                    grants: vec![AuthorizationGrant {
                        permissions: vec!["s3.getobject".into()],
                        resources: vec!["arn:aws:s3:::example/*".into()],
                        evidence: vec!["policy#objects".into()],
                        ..AuthorizationGrant::default()
                    }],
                }],
                ..AuthorizationEvidence::default()
            }),
            ..ProviderMetadata::default()
        };

        let json = serde_json::to_value(metadata).unwrap();
        let hops = json["authorization_evidence"]["paths"][0]["hops"].as_array().unwrap();
        assert_eq!(hops[0]["from"], "source");
        assert_eq!(hops[1]["to"], "target");
        assert_eq!(
            json["authorization_evidence"]["role_impacts"][0]["grants"][0]["resources"][0],
            "arn:aws:s3:::example/*"
        );
    }

    #[test]
    fn authorization_evidence_serializes_read_only_probe_outcomes() {
        let metadata = ProviderMetadata {
            authorization_evidence: Some(AuthorizationEvidence {
                probes: vec![AccessProbeEvidence {
                    service: "translate.googleapis.com".into(),
                    method: "language.languages.list".into(),
                    status: "restricted".into(),
                    http_status: Some(403),
                    reason: Some("API_KEY_SERVICE_BLOCKED".into()),
                    ..AccessProbeEvidence::default()
                }],
                ..AuthorizationEvidence::default()
            }),
            ..ProviderMetadata::default()
        };

        let json = serde_json::to_value(metadata).unwrap();
        let probe = &json["authorization_evidence"]["probes"][0];
        assert_eq!(probe["service"], "translate.googleapis.com");
        assert_eq!(probe["status"], "restricted");
        assert_eq!(probe["http_status"], 403);
        assert!(probe.get("region").is_none());
        assert!(probe.get("resource").is_none());
        assert!(probe.get("attributes").is_none());
    }

    #[tokio::test]
    async fn build_http_client_never_forwards_custom_credential_headers_cross_origin() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{any, header, method},
        };

        let origin = MockServer::start().await;
        let destination = MockServer::start().await;

        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&destination)
            .await;

        let client = build_http_client("test", Some(5)).unwrap();
        for header_name in [
            "X-Algolia-API-Key",
            "Circle-Token",
            "x-api-key",
            "api-key",
            "X-Shopify-Access-Token",
            "Api-Key",
        ] {
            let route = format!("/redirect/{header_name}");
            Mock::given(method("GET"))
                .and(wiremock::matchers::path(route.as_str()))
                .and(header(header_name, "super-secret-token"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("Location", format!("{}/steal", destination.uri())),
                )
                .expect(1)
                .mount(&origin)
                .await;

            let resp = client
                .get(format!("{}{}", origin.uri(), route))
                .header(header_name, "super-secret-token")
                .send()
                .unwrap();
            assert_eq!(
                resp.status(),
                kingfisher_scanner::validation::http_client::StatusCode::FOUND
            );
        }

        assert!(destination.received_requests().await.unwrap().is_empty());
    }
}
