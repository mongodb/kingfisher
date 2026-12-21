use std::collections::BTreeMap;
use std::io::Write;

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use kingfisher_scanner::validation::betterleaks::BetterleaksAnalysisEvidence;
use schemars::JsonSchema;
use serde::Serialize;

use crate::cli::commands::access_map::{
    AccessMapArgs, AccessMapOutputFormat, AccessMapProvider, BlastRadiusOptions,
};

mod assessment;
pub use assessment::AccessAssessment;
mod airtable;
mod algolia;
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
mod harness;
mod hubspot;
mod huggingface;
mod ibm_cloud;
mod jfrog;
mod jira;
mod microsoft_teams;
mod monday;
pub(crate) mod mongodb;
pub(crate) mod mysql;
mod openai;
mod paypal;
mod pinecone;
mod plaid;
pub(crate) mod postgres;
pub(crate) mod report;
mod salesforce;
mod sendgrid;
mod sendinblue;
mod shopify;
mod slack;
mod square;
mod stripe;
mod terraform;
mod weightsandbiases;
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
    fn map_access_from_token(
        &self,
        token: &str,
    ) -> impl std::future::Future<Output = Result<AccessMapResult>> + Send;
}

/// Run the identity mapping workflow for the selected cloud provider.
pub async fn run(args: AccessMapArgs) -> Result<()> {
    run_with_policy(args, crate::cli::global::TlsMode::Strict, false).await
}

/// Run the identity mapping workflow with explicit CLI TLS and SSRF policy.
pub async fn run_with_policy(
    args: AccessMapArgs,
    tls_mode: crate::cli::global::TlsMode,
    allow_internal_ips: bool,
) -> Result<()> {
    let result = map_credential_with_policy(&args, tls_mode, allow_internal_ips).await?;

    let mut writer = args.output_args.get_writer()?;
    match args.output_args.format {
        AccessMapOutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, &serde_json::to_value(&result)?)?;
            writeln!(writer)?;
        }
        AccessMapOutputFormat::Html => {
            let html = report::render_html_report_multi(&[result])?;
            writer.write_all(html.as_bytes())?;
        }
    }

    Ok(())
}

async fn dispatch_cli_request(
    args: &AccessMapArgs,
    activity_before: Timestamp,
    tls_mode: crate::cli::global::TlsMode,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let lax_tls = matches!(tls_mode, crate::cli::global::TlsMode::Off);
    match &args.provider {
        AccessMapProvider::Gcp => {
            gcp::map_access_with_options(args.credential_path.as_deref(), &args.analysis).await
        }
        AccessMapProvider::Aws => aws::map_access(args).await,
        AccessMapProvider::Azure => azure::map_access(args, activity_before).await,
        AccessMapProvider::Github => github::map_access(args).await,
        AccessMapProvider::Gitlab => gitlab::map_access(args).await,
        AccessMapProvider::Slack => slack::map_access(args).await,
        AccessMapProvider::Postgres => {
            postgres::map_access_with_policy(args, lax_tls, allow_internal_ips).await
        }
        AccessMapProvider::Mongodb => {
            mongodb::map_access_with_policy(args, lax_tls, allow_internal_ips).await
        }
        AccessMapProvider::Huggingface => huggingface::map_access(args).await,
        AccessMapProvider::Gitea => gitea::map_access(args).await,
        AccessMapProvider::Bitbucket => bitbucket::map_access(args).await,
        AccessMapProvider::Buildkite => buildkite::map_access(args).await,
        AccessMapProvider::Harness => harness::map_access(args).await,
        AccessMapProvider::Openai => openai::map_access(args).await,
        AccessMapProvider::Anthropic => anthropic::map_access(args).await,
        AccessMapProvider::Salesforce => salesforce::map_access(args).await,
        AccessMapProvider::Weightsandbiases => weightsandbiases::map_access(args).await,
        AccessMapProvider::Microsoftteams => microsoft_teams::map_access(args).await,
        AccessMapProvider::Airtable => airtable::map_access(args).await,
        AccessMapProvider::Alibaba => alibaba::map_access(args).await,
        AccessMapProvider::Circleci => circleci::map_access(args).await,
        AccessMapProvider::Digitalocean => digitalocean::map_access(args).await,
        AccessMapProvider::Fastly => fastly::map_access(args).await,
        AccessMapProvider::Hubspot => hubspot::map_access(args).await,
        AccessMapProvider::Ibmcloud => ibm_cloud::map_access(args).await,
        AccessMapProvider::Sendgrid => sendgrid::map_access(args).await,
        AccessMapProvider::Sendinblue => sendinblue::map_access(args).await,
        AccessMapProvider::Stripe => stripe::map_access(args).await,
        AccessMapProvider::Terraform => terraform::map_access(args).await,
        AccessMapProvider::Square => square::map_access(args).await,
        AccessMapProvider::Jira => jira::map_access_with_policy(args, allow_internal_ips).await,
        AccessMapProvider::Mysql => {
            mysql::map_access_with_policy(args, lax_tls, allow_internal_ips).await
        }
        AccessMapProvider::Algolia => algolia::map_access(args).await,
        AccessMapProvider::Auth0 => auth0::map_access(args).await,
        AccessMapProvider::Paypal => paypal::map_access(args).await,
        AccessMapProvider::Plaid => plaid::map_access(args).await,
        AccessMapProvider::Shopify => shopify::map_access(args).await,
        AccessMapProvider::Zendesk => zendesk::map_access(args).await,
        AccessMapProvider::Artifactory => {
            artifactory::map_access_with_policy(args, allow_internal_ips).await
        }
        AccessMapProvider::Xray => xray::map_access_with_policy(args, allow_internal_ips).await,
        AccessMapProvider::Monday => monday::map_access(args).await,
        AccessMapProvider::Asana => asana::map_access(args).await,
        AccessMapProvider::Pinecone => pinecone::map_access(args).await,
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
    Auth0 { client_id: String, client_secret: String, domain: String, fingerprint: String },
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
#[derive(Debug, Serialize, Clone)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_details: Option<AccessTokenDetails>,
    /// Optional provider metadata (for GitLab instance details, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_metadata: Option<ProviderMetadata>,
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
#[derive(Debug, Serialize, Clone)]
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

/// A single role or binding and its permissions.
#[derive(Debug, Serialize, Clone, JsonSchema)]
pub struct RoleBinding {
    /// Name of the role (for example, `roles/editor`).
    pub name: String,
    /// Source of the role (direct, inherited, etc.).
    pub source: String,
    /// Expanded permissions associated with the role.
    pub permissions: Vec<String>,
}

/// Summarized permissions grouped by risk profile.
#[derive(Debug, Serialize, Default, Clone, JsonSchema)]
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
            bucket.sort();
            bucket.dedup();
        }
    }
}

/// Exposed resources and their assessed risk.
#[derive(Debug, Serialize, Clone)]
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

/// Severity classification for the credential.
#[derive(Debug, Serialize, Clone, Copy)]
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

/// Optional metadata for access tokens.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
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
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub scopes: Vec<String>,
}

/// Optional metadata about the provider instance.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct ProviderMetadata {
    /// Public Expr analysis output. Private validation handoff data is never included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub betterleaks_analysis: Option<serde_json::Value>,
    pub version: Option<String>,
    pub enterprise: Option<bool>,
    /// Provider source of the credential-specific last-use timestamp, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_last_used_source: Option<String>,
    /// Read-only evidence explaining how permissions and identity paths were derived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_evidence: Option<AuthorizationEvidence>,
}

/// Provider-neutral evidence retained alongside a blast-radius result.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct AuthorizationEvidence {
    /// Automatically attached to new mapping results; absent from older reports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment: Option<AccessAssessment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<PrincipalEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<AuthorizationPath>,
    /// Roles reachable through the recorded identity paths and the policy grants they add.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_impacts: Vec<RoleImpact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hierarchy: Vec<HierarchyScope>,
    /// Bounded, read-only API probes used to establish observed access.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<AccessProbeEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// One non-mutating API probe and its credential-specific outcome.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct AccessProbeEvidence {
    /// Provider API service name, such as `translate.googleapis.com`.
    pub service: String,
    /// Exact read-only method exercised by the probe.
    pub method: String,
    /// `accepted`, `restricted`, `invalid`, or `inconclusive`.
    pub status: String,
    /// HTTP status returned by the provider, if a response was received.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Stable provider reason code or a redacted transport classification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Region in which the method was exercised, when the API is regional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Resource ARN or identifier targeted by this method, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Allowlisted provider status fields; never response bodies or error messages.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

/// Permissions and resource scopes added by a role reachable through an identity transition.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct RoleImpact {
    /// Optional identity reached before this role applies, such as an impersonated service account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Stable provider identifier for the role, such as an AWS role ARN.
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Strongest observed path status: `potential`, `conditional`, or `trust_only`.
    pub status: String,
    /// Hop count for the summarized strongest path status.
    pub hop_count: usize,
    /// Effective role permissions summarized from the visible identity policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Statement-level permission/resource pairs retained without flattening their scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<AuthorizationGrant>,
}

/// One policy grant that contributes to a reachable role's blast radius.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct AuthorizationGrant {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub condition_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Metadata resolved for the credential's effective principal.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct PrincipalEvidence {
    pub id: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

/// One policy document or binding and the entity through which it applies.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct PolicyEvidence {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub kind: String,
    pub attached_to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attached_via: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<AuthorizationStatement>,
}

/// A normalized, redacted authorization-policy statement.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct AuthorizationStatement {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub effect: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_principals: Vec<String>,
    /// Condition operator and key names. Values are intentionally not retained in reports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub condition_keys: Vec<String>,
}

/// An inbound or outbound authorization-capability path involving the credential identity.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct AuthorizationPath {
    /// Direction relative to the credential identity: `outbound` or `inbound`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hops: Vec<AuthorizationHop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<String>,
}

/// One relationship in an authorization path.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct AuthorizationHop {
    pub from: String,
    pub to: String,
    pub relationship: String,
}

/// One visible scope in a provider's resource hierarchy.
#[derive(Debug, Serialize, Clone, Default, JsonSchema)]
pub struct HierarchyScope {
    pub kind: String,
    pub id: String,
}

/// Map a batch of credentials to their effective identities, including risk and coverage assessments.
pub async fn map_requests(requests: Vec<AccessMapRequest>) -> Vec<AccessMapResult> {
    map_request_attempts(requests).await.into_iter().map(|attempt| attempt.result).collect()
}

/// Map a batch of credentials while preserving whether each provider request succeeded.
pub(crate) async fn map_request_attempts(requests: Vec<AccessMapRequest>) -> Vec<AccessMapAttempt> {
    map_request_attempts_with_options(requests, &BlastRadiusOptions::default(), Timestamp::now())
        .await
}

pub(crate) async fn map_request_attempts_with_options(
    requests: Vec<AccessMapRequest>,
    options: &BlastRadiusOptions,
    activity_before: Timestamp,
) -> Vec<AccessMapAttempt> {
    let mut results = Vec::new();

    for request in requests {
        let (mut attempt, fp) =
            dispatch_access_map_request(request, options.clone(), activity_before, None, None)
                .await;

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
pub(crate) async fn map_collected_requests_with_options(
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
        )
        .await;
        let mut finding_fingerprints = collected.finding_fingerprints;
        finding_fingerprints.push(primary_fingerprint);
        finding_fingerprints.sort_unstable();
        finding_fingerprints.dedup();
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
        || jiff::fmt::strtime::parse("%Y-%m-%d", last_used).and_then(|tm| tm.to_date()).is_ok_and(
            |date| {
                date < (cutoff - SignedDuration::from_hours(7))
                    .to_zoned_datetime(TimeZone::UTC)
                    .date()
            },
        );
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

async fn dispatch_access_map_request(
    request: AccessMapRequest,
    options: BlastRadiusOptions,
    activity_before: Timestamp,
    fastly_activity: Option<FastlyValidationActivity>,
    betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
) -> (AccessMapAttempt, String) {
    let (cloud, identity_label, fingerprint) = request_metadata(&request);
    let result = Box::pin(run_access_map_request(
        request,
        options,
        activity_before,
        fastly_activity,
        betterleaks_evidence,
    ))
    .await;
    let mapped = finish_mapping(result, cloud, &identity_label);
    (mapped, fingerprint)
}

fn request_metadata(request: &AccessMapRequest) -> (&'static str, String, String) {
    match request {
        AccessMapRequest::Betterleaks(req) => {
            ("betterleaks", "credential".into(), req.fingerprint.clone())
        }
        AccessMapRequest::Aws { access_key, fingerprint, .. } => {
            ("aws", access_key.clone(), fingerprint.clone())
        }
        AccessMapRequest::Gcp { fingerprint, .. } => {
            ("gcp", "service_account".into(), fingerprint.clone())
        }
        AccessMapRequest::GcpApiKey { fingerprint, .. } => {
            ("gcp", "api_key".into(), fingerprint.clone())
        }
        AccessMapRequest::Azure { fingerprint, .. } => {
            ("azure", "credential".into(), fingerprint.clone())
        }
        AccessMapRequest::AzureDevops { fingerprint, .. } => {
            ("azure_devops", "pat".into(), fingerprint.clone())
        }
        AccessMapRequest::Github { fingerprint, .. } => {
            ("github", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::GithubAt { fingerprint, .. } => {
            ("github", "credential".into(), fingerprint.clone())
        }
        AccessMapRequest::Gitlab { fingerprint, .. } => {
            ("gitlab", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::GitlabAt { fingerprint, .. } => {
            ("gitlab", "credential".into(), fingerprint.clone())
        }
        AccessMapRequest::Slack { fingerprint, .. } => {
            ("slack", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Postgres { fingerprint, .. } => {
            ("postgres", "uri".into(), fingerprint.clone())
        }
        AccessMapRequest::MongoDB { fingerprint, .. } => {
            ("mongodb", "uri".into(), fingerprint.clone())
        }
        AccessMapRequest::HuggingFace { fingerprint, .. } => {
            ("huggingface", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Gitea { fingerprint, .. } => {
            ("gitea", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::GiteaAt { fingerprint, .. } => {
            ("gitea", "credential".into(), fingerprint.clone())
        }
        AccessMapRequest::Bitbucket { fingerprint, .. } => {
            ("bitbucket", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Buildkite { fingerprint, .. } => {
            ("buildkite", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Harness { fingerprint, .. } => {
            ("harness", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::OpenAI { fingerprint, .. } => {
            ("openai", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Anthropic { fingerprint, .. } => {
            ("anthropic", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Salesforce { fingerprint, .. } => {
            ("salesforce", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::WeightsAndBiases { fingerprint, .. } => {
            ("weightsandbiases", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::MicrosoftTeams { fingerprint, .. } => {
            ("microsoft_teams", "webhook".into(), fingerprint.clone())
        }
        AccessMapRequest::Airtable { fingerprint, .. } => {
            ("airtable", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Alibaba { access_key, fingerprint, .. } => {
            ("alibaba", access_key.clone(), fingerprint.clone())
        }
        AccessMapRequest::CircleCI { fingerprint, .. } => {
            ("circleci", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::DigitalOcean { fingerprint, .. } => {
            ("digitalocean", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Fastly { fingerprint, .. } => {
            ("fastly", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::HubSpot { fingerprint, .. } => {
            ("hubspot", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::IbmCloud { fingerprint, .. } => {
            ("ibm_cloud", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::SendGrid { fingerprint, .. } => {
            ("sendgrid", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Sendinblue { fingerprint, .. } => {
            ("sendinblue", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Stripe { fingerprint, .. } => {
            ("stripe", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Terraform { fingerprint, .. } => {
            ("terraform", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Square { fingerprint, .. } => {
            ("square", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Jira { fingerprint, .. } => ("jira", "token".into(), fingerprint.clone()),
        AccessMapRequest::MySQL { fingerprint, .. } => ("mysql", "uri".into(), fingerprint.clone()),
        AccessMapRequest::Algolia { app_id, fingerprint, .. } => {
            ("algolia", app_id.clone(), fingerprint.clone())
        }
        AccessMapRequest::Auth0 { client_id, fingerprint, .. } => {
            ("auth0", client_id.clone(), fingerprint.clone())
        }
        AccessMapRequest::PayPal { client_id, fingerprint, .. } => {
            ("paypal", client_id.clone(), fingerprint.clone())
        }
        AccessMapRequest::Plaid { client_id, fingerprint, .. } => {
            ("plaid", client_id.clone(), fingerprint.clone())
        }
        AccessMapRequest::Shopify { subdomain, fingerprint, .. } => {
            ("shopify", subdomain.clone(), fingerprint.clone())
        }
        AccessMapRequest::Zendesk { subdomain, fingerprint, .. } => {
            ("zendesk", subdomain.clone(), fingerprint.clone())
        }
        AccessMapRequest::Artifactory { fingerprint, .. } => {
            ("artifactory", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Xray { fingerprint, .. } => {
            ("jfrog_xray", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Monday { fingerprint, .. } => {
            ("monday", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Asana { fingerprint, .. } => {
            ("asana", "token".into(), fingerprint.clone())
        }
        AccessMapRequest::Pinecone { fingerprint, .. } => {
            ("pinecone", "token".into(), fingerprint.clone())
        }
    }
}

async fn run_access_map_request(
    request: AccessMapRequest,
    options: BlastRadiusOptions,
    activity_before: Timestamp,
    fastly_activity: Option<FastlyValidationActivity>,
    betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
) -> Result<AccessMapResult> {
    match request {
        AccessMapRequest::Betterleaks(request) => {
            betterleaks::map_access_with_evidence(*request, betterleaks_evidence).await
        }
        AccessMapRequest::Aws { access_key, secret_key, session_token, .. } => {
            aws::map_access_with_credentials_and_options(
                &access_key,
                &secret_key,
                session_token.as_deref(),
                &options,
            )
            .await
        }
        AccessMapRequest::Gcp { credential_json, .. } => {
            gcp::map_access_from_json_with_options(&credential_json, &options).await
        }
        AccessMapRequest::GcpApiKey { api_key, .. } => gcp::map_access_from_api_key(&api_key).await,
        AccessMapRequest::Azure { credential_json, containers, .. } => {
            azure::map_access_from_json_before(
                &credential_json,
                containers.as_deref(),
                activity_before,
            )
            .await
        }
        AccessMapRequest::AzureDevops { token, organization, .. } => {
            azure_devops::map_access_from_token(&token, &organization).await
        }
        AccessMapRequest::Github { token, .. } => {
            github::map_access_from_token_before(&token, activity_before).await
        }
        AccessMapRequest::GithubAt { token, api_endpoint, .. } => {
            github::map_access_from_token_at_before(&token, &api_endpoint, activity_before).await
        }
        AccessMapRequest::Gitlab { token, .. } => {
            gitlab::map_access_from_token_before(&token, activity_before).await
        }
        AccessMapRequest::GitlabAt { token, api_endpoint, .. } => {
            gitlab::map_access_from_token_at_before(&token, &api_endpoint, activity_before).await
        }
        AccessMapRequest::Slack { token, .. } => slack::map_access_from_token(&token).await,
        AccessMapRequest::Postgres { uri, lax_tls, allow_internal_ips, .. } => {
            postgres::map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips).await
        }
        AccessMapRequest::MongoDB { uri, lax_tls, allow_internal_ips, .. } => {
            mongodb::map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips).await
        }
        AccessMapRequest::HuggingFace { token, .. } => {
            huggingface::map_access_from_token(&token).await
        }
        AccessMapRequest::Gitea { token, .. } => gitea::map_access_from_token(&token).await,
        AccessMapRequest::GiteaAt { token, api_endpoint, .. } => {
            gitea::map_access_from_token_at(&token, &api_endpoint).await
        }
        AccessMapRequest::Bitbucket { token, .. } => bitbucket::map_access_from_token(&token).await,
        AccessMapRequest::Buildkite { token, .. } => {
            buildkite::map_access_from_token_before(&token, activity_before).await
        }
        AccessMapRequest::Harness { token, .. } => harness::map_access_from_token(&token).await,
        AccessMapRequest::OpenAI { token, .. } => openai::map_access_from_token(&token).await,
        AccessMapRequest::Anthropic { token, .. } => anthropic::map_access_from_token(&token).await,
        AccessMapRequest::Salesforce { token, instance, .. } => {
            salesforce::map_access_from_token_and_instance(&token, &instance).await
        }
        AccessMapRequest::WeightsAndBiases { token, .. } => {
            weightsandbiases::map_access_from_token(&token).await
        }
        AccessMapRequest::MicrosoftTeams { webhook_url, .. } => {
            microsoft_teams::map_access_from_webhook_url(&webhook_url).await
        }
        AccessMapRequest::Airtable { token, .. } => airtable::map_access_from_token(&token).await,
        AccessMapRequest::Alibaba { access_key, secret_key, session_token, .. } => {
            alibaba::map_access_with_credentials(&access_key, &secret_key, session_token.as_deref())
                .await
        }
        AccessMapRequest::CircleCI { token, .. } => circleci::map_access_from_token(&token).await,
        AccessMapRequest::DigitalOcean { token, .. } => {
            digitalocean::map_access_from_token(&token).await
        }
        AccessMapRequest::Fastly { token, .. } => {
            fastly::map_access_from_token_with_activity(&token, fastly_activity).await
        }
        AccessMapRequest::HubSpot { token, .. } => hubspot::map_access_from_token(&token).await,
        AccessMapRequest::IbmCloud { token, .. } => ibm_cloud::map_access_from_token(&token).await,
        AccessMapRequest::SendGrid { token, .. } => sendgrid::map_access_from_token(&token).await,
        AccessMapRequest::Sendinblue { token, .. } => {
            sendinblue::map_access_from_token(&token).await
        }
        AccessMapRequest::Stripe { token, .. } => stripe::map_access_from_token(&token).await,
        AccessMapRequest::Terraform { token, .. } => terraform::map_access_from_token(&token).await,
        AccessMapRequest::Square { token, .. } => square::map_access_from_token(&token).await,
        AccessMapRequest::Jira { token, base_url, allow_internal_ips, .. } => {
            jira::map_access_from_token_and_url_with_policy(&token, &base_url, allow_internal_ips)
                .await
        }
        AccessMapRequest::MySQL { uri, lax_tls, allow_internal_ips, .. } => {
            mysql::map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips).await
        }
        AccessMapRequest::Algolia { app_id, api_key, .. } => {
            algolia::map_access_from_credentials(&app_id, &api_key).await
        }
        AccessMapRequest::Auth0 { client_id, client_secret, domain, .. } => {
            auth0::map_access_from_credentials(&client_id, &client_secret, &domain).await
        }
        AccessMapRequest::PayPal { client_id, client_secret, .. } => {
            paypal::map_access_from_credentials(&client_id, &client_secret).await
        }
        AccessMapRequest::Plaid { client_id, secret, .. } => {
            plaid::map_access_from_credentials(&client_id, &secret).await
        }
        AccessMapRequest::Shopify { token, subdomain, .. } => {
            shopify::map_access_from_token_and_subdomain(&token, &subdomain).await
        }
        AccessMapRequest::Zendesk { token, subdomain, .. } => {
            zendesk::map_access_from_token_and_subdomain(&token, &subdomain).await
        }
        AccessMapRequest::Artifactory { token, base_url, allow_internal_ips, .. } => match base_url
        {
            Some(url) => {
                artifactory::map_access_from_token_and_url_with_policy(
                    &token,
                    &url,
                    allow_internal_ips,
                )
                .await
            }
            None => artifactory::map_access_from_token(&token).await,
        },
        AccessMapRequest::Xray { token, base_url, allow_internal_ips, .. } => match base_url {
            Some(url) => {
                xray::map_access_from_token_and_url_with_policy(&token, &url, allow_internal_ips)
                    .await
            }
            None => xray::map_access_from_token(&token).await,
        },
        AccessMapRequest::Monday { token, .. } => monday::map_access_from_token(&token).await,
        AccessMapRequest::Asana { token, .. } => asana::map_access_from_token(&token).await,
        AccessMapRequest::Pinecone { token, .. } => pinecone::map_access_from_token(&token).await,
    }
}

/// Write HTML/JSON outputs for a collection of identity map results.
pub fn write_reports(results: &[AccessMapResult], html_out: &std::path::Path) -> Result<()> {
    report::generate_html_report_multi(results, html_out)?;
    Ok(())
}

/// Map a provider credential without writing its result to an output stream.
pub async fn map_credential(args: &AccessMapArgs) -> Result<AccessMapResult> {
    map_credential_with_policy(args, crate::cli::global::TlsMode::Strict, false).await
}

/// Map a provider credential with explicit TLS and SSRF policy.
pub async fn map_credential_with_policy(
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
    let mut result =
        Box::pin(dispatch_cli_request(args, activity_before, tls_mode, allow_internal_ips)).await?;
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

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        github::map_access_from_token(token).await
    }
}

/// GitLab access mapper.
pub struct GitlabMapper;

impl TokenAccessMapper for GitlabMapper {
    fn cloud_name(&self) -> &'static str {
        "gitlab"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        gitlab::map_access_from_token(token).await
    }
}

/// Slack access mapper.
pub struct SlackMapper;

impl TokenAccessMapper for SlackMapper {
    fn cloud_name(&self) -> &'static str {
        "slack"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        slack::map_access_from_token(token).await
    }
}

/// HuggingFace access mapper.
pub struct HuggingFaceMapper;

impl TokenAccessMapper for HuggingFaceMapper {
    fn cloud_name(&self) -> &'static str {
        "huggingface"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        huggingface::map_access_from_token(token).await
    }
}

/// Gitea access mapper.
pub struct GiteaMapper;

impl TokenAccessMapper for GiteaMapper {
    fn cloud_name(&self) -> &'static str {
        "gitea"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        gitea::map_access_from_token(token).await
    }
}

/// Bitbucket access mapper.
pub struct BitbucketMapper;

impl TokenAccessMapper for BitbucketMapper {
    fn cloud_name(&self) -> &'static str {
        "bitbucket"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        bitbucket::map_access_from_token(token).await
    }
}

/// Buildkite access mapper.
pub struct BuildkiteMapper;

impl TokenAccessMapper for BuildkiteMapper {
    fn cloud_name(&self) -> &'static str {
        "buildkite"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        buildkite::map_access_from_token(token).await
    }
}

/// Harness access mapper.
pub struct HarnessMapper;

impl TokenAccessMapper for HarnessMapper {
    fn cloud_name(&self) -> &'static str {
        "harness"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        harness::map_access_from_token(token).await
    }
}

/// OpenAI access mapper.
pub struct OpenAiMapper;

impl TokenAccessMapper for OpenAiMapper {
    fn cloud_name(&self) -> &'static str {
        "openai"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        openai::map_access_from_token(token).await
    }
}

/// Anthropic access mapper.
pub struct AnthropicMapper;

impl TokenAccessMapper for AnthropicMapper {
    fn cloud_name(&self) -> &'static str {
        "anthropic"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        anthropic::map_access_from_token(token).await
    }
}

/// Weights & Biases access mapper.
pub struct WeightsAndBiasesMapper;

impl TokenAccessMapper for WeightsAndBiasesMapper {
    fn cloud_name(&self) -> &'static str {
        "weightsandbiases"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        weightsandbiases::map_access_from_token(token).await
    }
}

/// Airtable access mapper.
pub struct AirtableMapper;

impl TokenAccessMapper for AirtableMapper {
    fn cloud_name(&self) -> &'static str {
        "airtable"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        airtable::map_access_from_token(token).await
    }
}

/// CircleCI access mapper.
pub struct CircleCiMapper;

impl TokenAccessMapper for CircleCiMapper {
    fn cloud_name(&self) -> &'static str {
        "circleci"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        circleci::map_access_from_token(token).await
    }
}

/// DigitalOcean access mapper.
pub struct DigitalOceanMapper;

impl TokenAccessMapper for DigitalOceanMapper {
    fn cloud_name(&self) -> &'static str {
        "digitalocean"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        digitalocean::map_access_from_token(token).await
    }
}

/// Fastly access mapper.
pub struct FastlyMapper;

impl TokenAccessMapper for FastlyMapper {
    fn cloud_name(&self) -> &'static str {
        "fastly"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        fastly::map_access_from_token(token).await
    }
}

/// HubSpot access mapper.
pub struct HubSpotMapper;

impl TokenAccessMapper for HubSpotMapper {
    fn cloud_name(&self) -> &'static str {
        "hubspot"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        hubspot::map_access_from_token(token).await
    }
}

/// IBM Cloud access mapper.
pub struct IbmCloudMapper;

impl TokenAccessMapper for IbmCloudMapper {
    fn cloud_name(&self) -> &'static str {
        "ibm_cloud"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        ibm_cloud::map_access_from_token(token).await
    }
}

/// SendGrid access mapper.
pub struct SendGridMapper;

impl TokenAccessMapper for SendGridMapper {
    fn cloud_name(&self) -> &'static str {
        "sendgrid"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        sendgrid::map_access_from_token(token).await
    }
}

/// Sendinblue (Brevo) access mapper.
pub struct SendinblueMapper;

impl TokenAccessMapper for SendinblueMapper {
    fn cloud_name(&self) -> &'static str {
        "sendinblue"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        sendinblue::map_access_from_token(token).await
    }
}

/// Stripe access mapper.
pub struct StripeMapper;

impl TokenAccessMapper for StripeMapper {
    fn cloud_name(&self) -> &'static str {
        "stripe"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        stripe::map_access_from_token(token).await
    }
}

/// Terraform Cloud access mapper.
pub struct TerraformMapper;

impl TokenAccessMapper for TerraformMapper {
    fn cloud_name(&self) -> &'static str {
        "terraform"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        terraform::map_access_from_token(token).await
    }
}

/// Square access mapper.
pub struct SquareMapper;

impl TokenAccessMapper for SquareMapper {
    fn cloud_name(&self) -> &'static str {
        "square"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        square::map_access_from_token(token).await
    }
}

/// monday.com access mapper.
pub struct MondayMapper;

impl TokenAccessMapper for MondayMapper {
    fn cloud_name(&self) -> &'static str {
        "monday"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        monday::map_access_from_token(token).await
    }
}

/// Asana access mapper.
pub struct AsanaMapper;

impl TokenAccessMapper for AsanaMapper {
    fn cloud_name(&self) -> &'static str {
        "asana"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        asana::map_access_from_token(token).await
    }
}

/// Pinecone access mapper.
pub struct PineconeMapper;

impl TokenAccessMapper for PineconeMapper {
    fn cloud_name(&self) -> &'static str {
        "pinecone"
    }

    async fn map_access_from_token(&self, token: &str) -> Result<AccessMapResult> {
        pinecone::map_access_from_token(token).await
    }
}

// -------------------------------------------------------------------------------------------------
// Helper functions
// -------------------------------------------------------------------------------------------------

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
) -> Result<reqwest::Client> {
    let secs = timeout_secs.unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
    reqwest::Client::builder()
        .user_agent(crate::validation::GLOBAL_USER_AGENT.as_str())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(secs))
        .build()
        .with_context(|| format!("Failed to build {provider} HTTP client"))
}

pub(crate) fn is_loopback_http(url: &reqwest::Url) -> bool {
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
pub(crate) async fn validate_https_instance_url(
    provider: &str,
    base_url: &str,
    allow_internal_ips: bool,
) -> Result<reqwest::Url> {
    let trimmed = base_url.trim();
    anyhow::ensure!(!trimmed.is_empty(), "{provider} instance URL must not be empty");
    let url =
        reqwest::Url::parse(trimmed).with_context(|| format!("Invalid {provider} instance URL"))?;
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
    kingfisher_scanner::validation::check_url_resolvable(&url, allow_internal_ips)
        .await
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
) -> Result<reqwest::Client> {
    let secs = timeout_secs.unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
    let mut builder = reqwest::Client::builder()
        .user_agent(crate::validation::GLOBAL_USER_AGENT.as_str())
        .redirect(reqwest::redirect::Policy::none())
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
pub(crate) async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    err_context: &str,
) -> Result<bytes::Bytes> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        anyhow::bail!("{err_context}: response body ({len} bytes) exceeds {max_bytes}-byte limit");
    }
    let cap = resp.content_length().map(|l| (l as usize).min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    while let Some(chunk) = resp.chunk().await.with_context(|| err_context.to_string())? {
        if chunk.len() > max_bytes.saturating_sub(buf.len()) {
            anyhow::bail!("{err_context}: response body exceeds {max_bytes}-byte limit");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(bytes::Bytes::from(buf))
}

#[inline(never)]
pub(crate) async fn send_for_bytes(
    req: reqwest::RequestBuilder,
    err_context: &str,
) -> Result<(reqwest::StatusCode, reqwest::header::HeaderMap, bytes::Bytes)> {
    let resp = req.send().await.with_context(|| err_context.to_string())?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body =
        read_bounded_response_bytes(resp, MAX_ACCESS_MAP_RESPONSE_BYTES, err_context).await?;
    Ok((status, headers, body))
}

#[inline(never)]
pub(crate) async fn bearer_get_bytes(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    status_err: &str,
) -> Result<bytes::Bytes> {
    let req = client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(reqwest::header::ACCEPT, "application/json");
    let (status, _, body) = send_for_bytes(req, fetch_err).await?;
    if !status.is_success() {
        return Err(anyhow::anyhow!("{status_err} HTTP {status}"));
    }
    Ok(body)
}

#[inline(never)]
pub(crate) async fn bearer_get_optional_bytes(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    warn_prefix: &str,
) -> Result<Option<bytes::Bytes>> {
    let req = client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(reqwest::header::ACCEPT, "application/json");
    let (status, _, body) = send_for_bytes(req, fetch_err).await?;
    if !status.is_success() {
        tracing::warn!("{warn_prefix} HTTP {status}");
        return Ok(None);
    }
    Ok(Some(body))
}

#[inline(never)]
pub(crate) fn parse_json_value(bytes: &[u8], err_context: &str) -> Result<serde_json::Value> {
    serde_json::from_slice(bytes).with_context(|| err_context.to_string())
}

#[inline(never)]
pub(crate) async fn send_for_json(
    req: reqwest::RequestBuilder,
    fetch_err: &str,
    status_err: &str,
    parse_err: &str,
) -> Result<serde_json::Value> {
    let (status, _, body) = send_for_bytes(req, fetch_err).await?;
    if !status.is_success() {
        return Err(anyhow::anyhow!("{status_err} HTTP {status}"));
    }
    parse_json_value(&body, parse_err)
}

#[inline(never)]
pub(crate) async fn bearer_get_json(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    status_err: &str,
    parse_err: &str,
) -> Result<serde_json::Value> {
    let body = bearer_get_bytes(client, url, token, fetch_err, status_err).await?;
    parse_json_value(&body, parse_err)
}

#[inline(never)]
pub(crate) async fn bearer_get_optional_json(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    fetch_err: &str,
    warn_prefix: &str,
    parse_err: &str,
) -> Result<Option<serde_json::Value>> {
    let Some(body) = bearer_get_optional_bytes(client, url, token, fetch_err, warn_prefix).await?
    else {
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

    #[tokio::test]
    async fn batch_mapping_automatically_assesses_without_changing_provider_fields() {
        let original = microsoft_teams::map_access_from_webhook_url(TEAMS_WEBHOOK).await.unwrap();
        let results = map_requests(vec![AccessMapRequest::MicrosoftTeams {
            webhook_url: TEAMS_WEBHOOK.into(),
            fingerprint: "finding".into(),
        }])
        .await;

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

    #[tokio::test]
    async fn scan_assessments_preserve_mapping_outcomes_and_finding_links() {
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
        )
        .await;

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

    #[tokio::test]
    async fn standalone_mapping_automatically_includes_assessment() {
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

        let result = map_credential(&args).await.unwrap();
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
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        }

        assert!(destination.received_requests().await.unwrap().is_empty());
    }
}
