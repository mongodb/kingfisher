use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as b64, URL_SAFE, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use quick_xml::{Reader, events::Event};
use reqwest::{Client, Url, header::HeaderValue};
use serde_json::Value as JsonValue;
use sha2::Sha256;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, AuthorizationEvidence,
    AuthorizationStatement, HierarchyScope, PermissionSummary, PolicyEvidence, PrincipalEvidence,
    ProviderMetadata, ResourceExposure, RoleBinding, Severity, build_recommendations, json_array,
    json_bool, json_string as val_string, json_string_vec, severity_to_str,
};

const DEFAULT_AUTHORITY_HOST: &str = "https://login.microsoftonline.com";
const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com";
const DEFAULT_MANAGEMENT_BASE_URL: &str = "https://management.azure.com";
const MICROSOFT_ACCOUNT_TENANT_ID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const MAX_GRAPH_PAGES: usize = 10;
const MAX_ARM_PAGES: usize = 10;
const MAX_SUBSCRIPTIONS: usize = 25;
const MAX_RBAC_PRINCIPALS: usize = 10;
const MAX_ROLE_DEFINITIONS: usize = 100;
const CREDENTIAL_ACTIVITY_PATH: &str = "beta/reports/appCredentialSignInActivities";
const CREDENTIAL_ACTIVITY_SOURCE: &str = "Microsoft Entra application credential sign-in activity";
const CREDENTIAL_ACTIVITY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CREDENTIAL_ACTIVITY_PAGES: usize = 3;
const MAX_CREDENTIAL_ACTIVITY_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy)]
enum StorageService {
    Blob,
    File,
    Queue,
}

impl StorageService {
    fn endpoint_suffix(self) -> &'static str {
        match self {
            StorageService::Blob => "blob.core.windows.net",
            StorageService::File => "file.core.windows.net",
            StorageService::Queue => "queue.core.windows.net",
        }
    }

    fn resource_type(self) -> &'static str {
        match self {
            StorageService::Blob => "storage_container",
            StorageService::File => "storage_file_share",
            StorageService::Queue => "storage_queue",
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            StorageService::Blob => "blob containers",
            StorageService::File => "file shares",
            StorageService::Queue => "queues",
        }
    }
}

pub(super) async fn map_access(
    args: &AccessMapArgs,
    activity_before: Timestamp,
) -> Result<AccessMapResult> {
    let path = args
        .credential_path
        .as_deref()
        .ok_or_else(|| anyhow!("Azure access-map requires a credential JSON path"))?;
    let data = std::fs::read_to_string(path).context("Failed to read credential file")?;
    map_access_from_json_before(&data, None, activity_before).await
}

pub(super) async fn map_access_from_json_before(
    data: &str,
    containers_hint: Option<&[String]>,
    activity_before: Timestamp,
) -> Result<AccessMapResult> {
    let credential = parse_azure_credentials(data)?;
    match credential {
        AzureCredential::Storage { storage_account, storage_key } => {
            map_storage_access(storage_account, storage_key, containers_hint).await
        }
        AzureCredential::Enterprise(config) => map_enterprise_access(config, activity_before).await,
    }
}

async fn map_storage_access(
    storage_account: String,
    storage_key: String,
    containers_hint: Option<&[String]>,
) -> Result<AccessMapResult> {
    let mut risk_notes =
        vec!["Storage account keys grant full control over the storage account".to_string()];

    let containers = match containers_hint {
        Some(list) if !list.is_empty() => list.to_vec(),
        _ => match list_service_items(&storage_account, &storage_key, StorageService::Blob).await {
            Ok(list) => list,
            Err(err) => {
                risk_notes.push(format!("Container enumeration failed: {err}"));
                Vec::new()
            }
        },
    };
    let file_shares =
        match list_service_items(&storage_account, &storage_key, StorageService::File).await {
            Ok(list) => list,
            Err(err) => {
                risk_notes.push(format!("File share enumeration failed: {err}"));
                Vec::new()
            }
        };
    let queues =
        match list_service_items(&storage_account, &storage_key, StorageService::Queue).await {
            Ok(list) => list,
            Err(err) => {
                risk_notes.push(format!("Queue enumeration failed: {err}"));
                Vec::new()
            }
        };

    let severity = Severity::Critical;
    let permissions =
        PermissionSummary { admin: vec!["storage:*".into()], ..PermissionSummary::default() };

    let roles = vec![RoleBinding {
        name: "storage_account_key".into(),
        source: "shared_key".into(),
        permissions: vec!["storage:*".into()],
    }];

    let mut resources = Vec::new();
    resources.push(ResourceExposure {
        resource_type: "storage_account".into(),
        name: storage_account.clone(),
        permissions: vec!["storage:*".into()],
        risk: "critical".into(),
        reason: "Storage account accessible with shared key".into(),
    });

    push_storage_resources(
        &mut resources,
        containers,
        StorageService::Blob,
        "Blob container accessible with shared key",
        "Blob container list unavailable; storage account key still grants full access",
    );
    push_storage_resources(
        &mut resources,
        file_shares,
        StorageService::File,
        "File share accessible with shared key",
        "File share list unavailable; storage account key still grants full access",
    );
    push_storage_resources(
        &mut resources,
        queues,
        StorageService::Queue,
        "Queue accessible with shared key",
        "Queue list unavailable; storage account key still grants full access",
    );

    let identity = AccessSummary {
        id: storage_account,
        access_type: "storage_account_key".into(),
        project: None,
        tenant: None,
        account_id: None,
    };

    Ok(AccessMapResult {
        cloud: "azure".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: None,
        provider_metadata: None,
        fingerprint: None,
    })
}

enum AzureCredential {
    Storage { storage_account: String, storage_key: String },
    Enterprise(EnterpriseCredential),
}

#[derive(Clone)]
struct EnterpriseCredential {
    tenant_id: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    client_secret_id: Option<Uuid>,
    graph_access_token: Option<String>,
    graph_activity_access_token: Option<String>,
    management_access_token: Option<String>,
    authority_host: String,
    graph_base_url: String,
    management_base_url: String,
}

#[derive(Default)]
struct AzureTokens {
    graph: Option<String>,
    management: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct TokenClaims {
    audience: Option<String>,
    tenant_id: Option<String>,
    object_id: Option<String>,
    client_id: Option<String>,
    subject: Option<String>,
    name: Option<String>,
    username: Option<String>,
    token_type: Option<String>,
    version: Option<String>,
    scopes: Vec<String>,
    roles: Vec<String>,
    groups: Vec<String>,
    directory_roles: Vec<String>,
    expires_at: Option<i64>,
}

impl TokenClaims {
    fn is_application(&self) -> bool {
        self.token_type.as_deref() == Some("app")
            || (!self.roles.is_empty() && self.scopes.is_empty())
            || (self.client_id.is_some() && self.username.is_none() && self.scopes.is_empty())
    }

    fn permissions(&self) -> Vec<String> {
        let mut values = self.roles.clone();
        values.extend(self.scopes.clone());
        values.sort();
        values.dedup();
        values
    }

    fn merge_missing(&mut self, other: &Self) {
        if self.audience.is_none() {
            self.audience.clone_from(&other.audience);
        }
        if self.tenant_id.is_none() {
            self.tenant_id.clone_from(&other.tenant_id);
        }
        if self.object_id.is_none() {
            self.object_id.clone_from(&other.object_id);
        }
        if self.client_id.is_none() {
            self.client_id.clone_from(&other.client_id);
        }
        if self.subject.is_none() {
            self.subject.clone_from(&other.subject);
        }
        if self.name.is_none() {
            self.name.clone_from(&other.name);
        }
        if self.username.is_none() {
            self.username.clone_from(&other.username);
        }
        if self.token_type.is_none() {
            self.token_type.clone_from(&other.token_type);
        }
        if self.version.is_none() {
            self.version.clone_from(&other.version);
        }
        if self.expires_at.is_none() {
            self.expires_at = other.expires_at;
        }
        self.scopes.extend(other.scopes.iter().cloned());
        self.roles.extend(other.roles.iter().cloned());
        self.groups.extend(other.groups.iter().cloned());
        self.directory_roles.extend(other.directory_roles.iter().cloned());
        sort_dedup(&mut self.scopes);
        sort_dedup(&mut self.roles);
        sort_dedup(&mut self.groups);
        sort_dedup(&mut self.directory_roles);
    }
}

#[derive(Debug, Default, Clone)]
struct GraphPrincipal {
    id: String,
    app_id: Option<String>,
    display_name: Option<String>,
    user_principal_name: Option<String>,
    mail: Option<String>,
    user_type: Option<String>,
    service_principal_type: Option<String>,
    account_enabled: Option<bool>,
    app_owner_organization_id: Option<String>,
}

impl GraphPrincipal {
    fn from_value(v: &JsonValue) -> Self {
        Self {
            id: val_string(v, "id").unwrap_or_default(),
            app_id: val_string(v, "appId"),
            display_name: val_string(v, "displayName"),
            user_principal_name: val_string(v, "userPrincipalName"),
            mail: val_string(v, "mail"),
            user_type: val_string(v, "userType"),
            service_principal_type: val_string(v, "servicePrincipalType"),
            account_enabled: json_bool(v, "accountEnabled"),
            app_owner_organization_id: val_string(v, "appOwnerOrganizationId"),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct GraphDirectoryObject {
    id: String,
    display_name: Option<String>,
    odata_type: Option<String>,
}

impl GraphDirectoryObject {
    fn from_value(v: &JsonValue) -> Self {
        Self {
            id: val_string(v, "id").unwrap_or_default(),
            display_name: val_string(v, "displayName"),
            odata_type: val_string(v, "@odata.type"),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct GraphOrganization {
    id: String,
    display_name: Option<String>,
}

impl GraphOrganization {
    fn from_value(v: &JsonValue) -> Self {
        Self {
            id: val_string(v, "id").unwrap_or_default(),
            display_name: val_string(v, "displayName"),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ArmSubscription {
    subscription_id: String,
    display_name: Option<String>,
    state: Option<String>,
    tenant_id: Option<String>,
}

impl ArmSubscription {
    fn from_value(v: &JsonValue) -> Self {
        Self {
            subscription_id: val_string(v, "subscriptionId").unwrap_or_default(),
            display_name: val_string(v, "displayName"),
            state: val_string(v, "state"),
            tenant_id: val_string(v, "tenantId"),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ArmResourceGroup {
    id: String,
    name: String,
    location: Option<String>,
}

impl ArmResourceGroup {
    fn from_value(v: &JsonValue) -> Self {
        Self {
            id: val_string(v, "id").unwrap_or_default(),
            name: val_string(v, "name").unwrap_or_default(),
            location: val_string(v, "location"),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ArmRoleAssignment {
    id: String,
    properties: ArmRoleAssignmentProperties,
}

impl ArmRoleAssignment {
    fn from_value(v: &JsonValue) -> Self {
        let props = v.get("properties");
        Self {
            id: val_string(v, "id").unwrap_or_default(),
            properties: props
                .map(|p| ArmRoleAssignmentProperties {
                    role_definition_id: val_string(p, "roleDefinitionId").unwrap_or_default(),
                    scope: val_string(p, "scope").unwrap_or_default(),
                    principal_id: val_string(p, "principalId"),
                    principal_type: val_string(p, "principalType"),
                    condition: val_string(p, "condition"),
                })
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ArmRoleAssignmentProperties {
    role_definition_id: String,
    scope: String,
    principal_id: Option<String>,
    principal_type: Option<String>,
    condition: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct ArmRoleDefinition {
    id: String,
    properties: ArmRoleDefinitionProperties,
}

impl ArmRoleDefinition {
    fn from_value(v: &JsonValue) -> Self {
        let props = v.get("properties");
        Self {
            id: val_string(v, "id").unwrap_or_default(),
            properties: props
                .map(|p| ArmRoleDefinitionProperties {
                    role_name: val_string(p, "roleName"),
                    permissions: json_array(p, "permissions")
                        .iter()
                        .map(|perm| ArmRolePermission {
                            actions: json_string_vec(perm, "actions"),
                            data_actions: json_string_vec(perm, "dataActions"),
                            not_actions: json_string_vec(perm, "notActions"),
                            not_data_actions: json_string_vec(perm, "notDataActions"),
                        })
                        .collect(),
                })
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ArmRoleDefinitionProperties {
    role_name: Option<String>,
    permissions: Vec<ArmRolePermission>,
}

#[derive(Debug, Default, Clone)]
struct ArmRolePermission {
    actions: Vec<String>,
    data_actions: Vec<String>,
    not_actions: Vec<String>,
    not_data_actions: Vec<String>,
}

#[derive(Clone)]
struct RbacPrincipal {
    id: String,
    source: String,
}

fn parse_azure_credentials(data: &str) -> Result<AzureCredential> {
    let values = parse_credential_values(data)?;

    let storage_account =
        find_value(&values, &["storage_account", "storageAccount", "account_name", "AccountName"]);
    let storage_key =
        find_value(&values, &["storage_key", "storageKey", "account_key", "AccountKey"]);
    if let (Some(storage_account), Some(storage_key)) = (storage_account, storage_key) {
        return Ok(AzureCredential::Storage { storage_account, storage_key });
    }

    let tenant_id = find_value(
        &values,
        &["tenant_id", "tenantId", "tenant", "AZURE_TENANT_ID", "ARM_TENANT_ID"],
    );
    let client_id = find_value(
        &values,
        &["client_id", "clientId", "appId", "application_id", "AZURE_CLIENT_ID", "ARM_CLIENT_ID"],
    );
    let client_secret = find_value(
        &values,
        &["client_secret", "clientSecret", "password", "AZURE_CLIENT_SECRET", "ARM_CLIENT_SECRET"],
    );
    let generic_access_token = find_value(&values, &["access_token", "accessToken"]);
    let mut graph_access_token =
        find_value(&values, &["graph_access_token", "graphAccessToken", "MS_GRAPH_TOKEN"]);
    let mut management_access_token = find_value(
        &values,
        &["management_access_token", "managementAccessToken", "arm_access_token", "armAccessToken"],
    );

    if let Some(token) = generic_access_token {
        match decode_token_claims(&token).audience.as_deref() {
            Some(audience) if is_management_audience(audience) => {
                management_access_token.get_or_insert(token);
            }
            _ => {
                graph_access_token.get_or_insert(token);
            }
        }
    }

    let has_client_credentials =
        tenant_id.is_some() && client_id.is_some() && client_secret.is_some();
    if !has_client_credentials && graph_access_token.is_none() && management_access_token.is_none()
    {
        bail!(
            "Azure credential file must contain storage_account/storage_key, \
             tenant_id/client_id/client_secret, or an Azure access token"
        );
    }
    let client_secret_id = if has_client_credentials {
        find_value(&values, &["client_secret_id", "clientSecretId", "AZURE_CLIENT_SECRET_ID"])
            .and_then(|id| Uuid::parse_str(&id).ok())
    } else {
        None
    };

    Ok(AzureCredential::Enterprise(EnterpriseCredential {
        tenant_id,
        client_id,
        client_secret,
        client_secret_id,
        graph_access_token,
        graph_activity_access_token: find_value(
            &values,
            &["graph_activity_access_token", "graphActivityAccessToken"],
        ),
        management_access_token,
        authority_host: find_value(
            &values,
            &["authority_host", "authorityHost", "AZURE_AUTHORITY_HOST"],
        )
        .unwrap_or_else(|| DEFAULT_AUTHORITY_HOST.to_string()),
        graph_base_url: find_value(
            &values,
            &["graph_base_url", "graphBaseUrl", "AZURE_GRAPH_BASE_URL"],
        )
        .unwrap_or_else(|| DEFAULT_GRAPH_BASE_URL.to_string()),
        management_base_url: find_value(
            &values,
            &["management_base_url", "managementBaseUrl", "AZURE_MANAGEMENT_BASE_URL"],
        )
        .unwrap_or_else(|| DEFAULT_MANAGEMENT_BASE_URL.to_string()),
    }))
}

fn parse_credential_values(data: &str) -> Result<BTreeMap<String, String>> {
    if let Ok(JsonValue::Object(object)) = serde_json::from_slice::<JsonValue>(data.as_bytes()) {
        return Ok(object
            .into_iter()
            .filter_map(|(key, value)| value.as_str().map(|value| (key, value.to_string())))
            .collect());
    }

    let mut values = BTreeMap::new();
    for line in data.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']);
        if !key.trim().is_empty() && !value.is_empty() {
            values.insert(key.trim().to_string(), value.to_string());
        }
    }

    if values.is_empty() {
        bail!("Azure credential file must be a JSON object or KEY=VALUE document");
    }
    Ok(values)
}

fn find_value(values: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|candidate| {
        values.iter().find_map(|(key, value)| {
            key.eq_ignore_ascii_case(candidate)
                .then(|| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
    })
}

async fn map_enterprise_access(
    config: EnterpriseCredential,
    activity_before: Timestamp,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("Azure access-map", Some(20))?;
    let mut risk_notes = Vec::new();
    let activity_ids = config
        .client_secret_id
        .zip(config.client_id.as_deref().and_then(|app_id| Uuid::parse_str(app_id).ok()));
    // A separate observer can read the report before this mapper authenticates with the secret.
    let mut last_used_at = if let (Some((key_id, app_id)), Some(observer)) =
        (activity_ids, config.graph_activity_access_token.as_deref())
    {
        Box::pin(fetch_client_secret_last_used(
            &client,
            &config.graph_base_url,
            observer,
            app_id,
            key_id,
            activity_before,
        ))
        .await
    } else {
        None
    };
    let tokens = Box::pin(acquire_enterprise_tokens(&client, &config, &mut risk_notes)).await?;

    let graph_claims = tokens.graph.as_deref().map(decode_token_claims).unwrap_or_default();
    let management_claims =
        tokens.management.as_deref().map(decode_token_claims).unwrap_or_default();
    let mut claims = graph_claims.clone();
    claims.merge_missing(&management_claims);

    if claims.tenant_id.is_none() {
        claims.tenant_id.clone_from(&config.tenant_id);
    }
    if claims.client_id.is_none() {
        claims.client_id.clone_from(&config.client_id);
    }
    if claims.token_type.is_none() && config.client_secret.is_some() {
        claims.token_type = Some("app".into());
    }
    if let Some((key_id, app_id)) = activity_ids {
        let mapped_app_id = claims.client_id.as_deref().and_then(|id| Uuid::parse_str(id).ok());
        if mapped_app_id != Some(app_id) {
            last_used_at = None;
        } else if config.graph_activity_access_token.is_none()
            && let Some(graph_token) = tokens.graph.as_deref()
        {
            last_used_at = Box::pin(fetch_client_secret_last_used(
                &client,
                &config.graph_base_url,
                graph_token,
                app_id,
                key_id,
                activity_before,
            ))
            .await;
        }
    }
    let credential_last_used_source =
        last_used_at.as_ref().map(|_| CREDENTIAL_ACTIVITY_SOURCE.into());

    let mut graph = GraphMapping::default();
    if let Some(graph_token) = tokens.graph.as_deref() {
        graph = Box::pin(map_graph_access(
            &client,
            &config.graph_base_url,
            graph_token,
            &claims,
            &mut risk_notes,
        ))
        .await;
    } else {
        risk_notes.push(
            "No Microsoft Graph token was available; Entra directory enumeration was skipped"
                .into(),
        );
    }

    let principal_id = graph
        .principal
        .as_ref()
        .map(|principal| principal.id.as_str())
        .filter(|value| !value.is_empty())
        .or(claims.object_id.as_deref());
    let mut rbac_principals = BTreeMap::<String, String>::new();
    if let Some(principal_id) = principal_id {
        rbac_principals.insert(principal_id.to_string(), "direct principal".into());
    }
    for membership in &graph.memberships {
        if membership.odata_type.as_deref().is_some_and(|kind| kind.ends_with("group"))
            && !membership.id.is_empty()
        {
            rbac_principals.insert(
                membership.id.clone(),
                format!(
                    "Entra group {}",
                    membership.display_name.as_deref().unwrap_or(&membership.id)
                ),
            );
        }
    }
    for group_id in &claims.groups {
        rbac_principals
            .entry(group_id.clone())
            .or_insert_with(|| format!("Entra group {group_id}"));
    }
    let rbac_principals: Vec<RbacPrincipal> =
        rbac_principals.into_iter().map(|(id, source)| RbacPrincipal { id, source }).collect();

    let mut arm = ArmMapping::default();
    if let Some(management_token) = tokens.management.as_deref() {
        arm = Box::pin(map_arm_access(
            &client,
            &config.management_base_url,
            management_token,
            &rbac_principals,
            &mut risk_notes,
        ))
        .await;
    } else {
        risk_notes.push(
            "No Azure Resource Manager token was available; subscription and RBAC enumeration \
             was skipped"
                .into(),
        );
    }

    let mut permissions = PermissionSummary::default();
    let graph_permissions = graph_claims.permissions();
    for permission in &graph_permissions {
        classify_graph_permission(permission, &mut permissions);
    }
    merge_permissions(&mut permissions, arm.permissions.clone());

    let mut roles = Vec::new();
    if !graph_permissions.is_empty() {
        roles.push(RoleBinding {
            name: if graph_claims.is_application() {
                "microsoft_graph_application_permissions".into()
            } else {
                "microsoft_graph_delegated_scopes".into()
            },
            source: "access_token_claims".into(),
            permissions: graph_permissions.clone(),
        });
    }
    roles.extend(arm.roles.iter().cloned());
    let mut resources = graph.resources.clone();
    resources.extend(arm.resources.clone());

    if resources.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "entra_tenant".into(),
            name: claims
                .tenant_id
                .clone()
                .or(config.tenant_id.clone())
                .unwrap_or_else(|| "unknown_tenant".into()),
            permissions: graph_permissions.clone(),
            risk: severity_to_str(Severity::Medium).into(),
            reason: "Azure credential authenticated, but resource enumeration was restricted"
                .into(),
        });
    }

    for membership in &graph.memberships {
        if membership.odata_type.as_deref().is_some_and(|kind| kind.ends_with("directoryRole")) {
            roles.push(RoleBinding {
                name: membership.display_name.clone().unwrap_or_else(|| membership.id.clone()),
                source: "entra_directory_role".into(),
                permissions: Vec::new(),
            });
        }
    }

    let severity = derive_enterprise_severity(&permissions, &graph.memberships, &arm);
    let mut recommendations = build_recommendations(severity);
    recommendations.push(
        "Review Microsoft Graph admin consent, Entra directory roles, and Azure RBAC assignments"
            .into(),
    );
    if config.client_secret.is_some() {
        recommendations.push(
            "Replace long-lived client secrets with managed identity, workload identity \
             federation, or certificate authentication"
                .into(),
        );
    }

    // Collection diagnostics are coverage limitations. Capture them before
    // informational identity/inventory notes, without parsing English wording.
    let limitations = risk_notes.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let principal = graph.principal.as_ref();
    let identity_id = principal
        .and_then(|value| {
            value
                .user_principal_name
                .clone()
                .or(value.display_name.clone())
                .or(value.app_id.clone())
                .or_else(|| (!value.id.is_empty()).then(|| value.id.clone()))
        })
        .or_else(|| claims.username.clone())
        .or_else(|| claims.name.clone())
        .or_else(|| claims.object_id.clone())
        .or_else(|| claims.client_id.clone())
        .unwrap_or_else(|| "azure_principal".into());
    let access_type = if claims.is_application() || config.client_secret.is_some() {
        "entra_service_principal"
    } else {
        "entra_delegated_user"
    };
    let tenant_id = graph
        .organization
        .as_ref()
        .map(|organization| organization.id.clone())
        .filter(|value| !value.is_empty())
        .or(claims.tenant_id.clone())
        .or(config.tenant_id.clone());

    if let Some(organization) = &graph.organization
        && let Some(name) = organization.display_name.as_deref()
    {
        risk_notes.push(format!("Microsoft Entra tenant: {name}"));
    }
    if graph_claims.is_application() && !graph_permissions.is_empty() {
        risk_notes.push(format!(
            "Application token carries {} Microsoft Graph application permission(s)",
            graph_permissions.len()
        ));
    } else if !graph_permissions.is_empty() {
        risk_notes.push(format!(
            "Delegated token carries {} Microsoft Graph scope(s)",
            graph_permissions.len()
        ));
    }
    if !arm.subscriptions.is_empty() {
        risk_notes.push(format!(
            "Azure Resource Manager exposed {} subscription(s)",
            arm.subscriptions.len()
        ));
    }

    let mut evidence = AuthorizationEvidence {
        principal: Some(PrincipalEvidence {
            id: claims.object_id.clone().unwrap_or_else(|| identity_id.clone()),
            kind: access_type.into(),
            name: Some(identity_id.clone()),
            groups: rbac_principals
                .iter()
                .filter(|principal| principal.source != "direct principal")
                .map(|principal| principal.id.clone())
                .collect(),
            attributes: BTreeMap::from([(
                "identity_source".into(),
                if graph.principal.is_some() {
                    "microsoft_graph".into()
                } else {
                    "token_claims".into()
                },
            )]),
            ..Default::default()
        }),
        policies: arm.policies.clone(),
        hierarchy: arm
            .subscriptions
            .iter()
            .map(|subscription| HierarchyScope {
                kind: "subscription".into(),
                id: subscription.subscription_id.clone(),
            })
            .collect(),
        limitations,
        ..Default::default()
    };
    if !graph_permissions.is_empty() {
        evidence.policies.push(PolicyEvidence {
            id: "microsoft_graph_token_claims".into(),
            kind: "token_claims".into(),
            attached_to: claims.object_id.clone().unwrap_or_else(|| identity_id.clone()),
            scope: tenant_id.clone(),
            statements: vec![AuthorizationStatement {
                id: "token_permissions".into(),
                effect: "Allow".into(),
                actions: graph_permissions.clone(),
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    evidence.limitations.push("Azure RBAC deny assignments, management-group inheritance, activation requirements, and assignment conditions are not fully evaluated; visible grants are potential capabilities".into());
    evidence.limitations.push("Azure RBAC wildcard grants retain their exclusions in policy evidence; summary permissions do not enumerate the complete provider action catalog".into());

    Ok(AccessMapResult {
        cloud: "azure".into(),
        identity: AccessSummary {
            id: identity_id,
            access_type: access_type.into(),
            project: arm
                .subscriptions
                .first()
                .map(|subscription| subscription.subscription_id.clone()),
            tenant: tenant_id,
            account_id: claims.client_id.clone(),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations,
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: principal.and_then(|value| value.display_name.clone()).or(claims.name.clone()),
            username: principal
                .and_then(|value| value.user_principal_name.clone())
                .or(claims.username.clone()),
            account_type: Some(access_type.into()),
            email: principal.and_then(|value| value.mail.clone()),
            token_type: Some(if config.client_secret.is_some() {
                "oauth2_client_credentials".into()
            } else {
                "oauth2_access_token".into()
            }),
            expires_at: claims.expires_at.and_then(format_timestamp),
            last_used_at,
            user_id: claims.object_id.clone(),
            scopes: graph_permissions,
            ..AccessTokenDetails::default()
        }),
        provider_metadata: Some(ProviderMetadata {
            version: claims.version,
            credential_last_used_source,
            enterprise: claims
                .tenant_id
                .as_deref()
                .map(|tenant_id| tenant_id != MICROSOFT_ACCOUNT_TENANT_ID),
            authorization_evidence: Some(evidence),
            ..ProviderMetadata::default()
        }),
        fingerprint: None,
    })
}

async fn acquire_enterprise_tokens(
    client: &Client,
    config: &EnterpriseCredential,
    risk_notes: &mut Vec<String>,
) -> Result<AzureTokens> {
    let mut tokens = AzureTokens {
        graph: config.graph_access_token.clone(),
        management: config.management_access_token.clone(),
    };

    let (Some(tenant_id), Some(client_id), Some(client_secret)) =
        (config.tenant_id.as_deref(), config.client_id.as_deref(), config.client_secret.as_deref())
    else {
        if tokens.graph.is_none() && tokens.management.is_none() {
            bail!("Azure enterprise credential did not contain usable access tokens");
        }
        return Ok(tokens);
    };

    if tokens.graph.is_none() {
        let scope = default_scope(&config.graph_base_url);
        match request_client_token(
            client,
            &config.authority_host,
            tenant_id,
            client_id,
            client_secret,
            &scope,
        )
        .await
        {
            Ok(token) => tokens.graph = Some(token),
            Err(err) => {
                warn!("Azure access-map: Microsoft Graph token acquisition failed: {err}");
                risk_notes.push(format!("Microsoft Graph token acquisition failed: {err}"));
            }
        }
    }

    if tokens.management.is_none() {
        let scope = default_scope(&config.management_base_url);
        match request_client_token(
            client,
            &config.authority_host,
            tenant_id,
            client_id,
            client_secret,
            &scope,
        )
        .await
        {
            Ok(token) => tokens.management = Some(token),
            Err(err) => {
                warn!("Azure access-map: Resource Manager token acquisition failed: {err}");
                risk_notes.push(format!("Azure Resource Manager token acquisition failed: {err}"));
            }
        }
    }

    if tokens.graph.is_none() && tokens.management.is_none() {
        bail!("Azure client credentials could not acquire a Microsoft Graph or management token");
    }
    Ok(tokens)
}

async fn fetch_client_secret_last_used(
    client: &Client,
    graph_base_url: &str,
    access_token: &str,
    app_id: Uuid,
    key_id: Uuid,
    activity_before: Timestamp,
) -> Option<String> {
    match tokio::time::timeout(
        CREDENTIAL_ACTIVITY_TIMEOUT,
        read_client_secret_activity(
            client,
            graph_base_url,
            access_token,
            app_id,
            key_id,
            activity_before,
        ),
    )
    .await
    {
        Ok(Ok(last_used_at)) => last_used_at,
        Ok(Err(err)) => {
            debug!("Azure access-map: client secret activity unavailable: {err}");
            None
        }
        Err(_) => {
            debug!("Azure access-map: client secret activity lookup timed out");
            None
        }
    }
}

async fn read_client_secret_activity(
    client: &Client,
    graph_base_url: &str,
    access_token: &str,
    app_id: Uuid,
    key_id: Uuid,
    activity_before: Timestamp,
) -> Result<Option<String>> {
    let endpoint = append_url(graph_base_url, CREDENTIAL_ACTIVITY_PATH)
        .context("Invalid Microsoft Graph credential activity endpoint")?;
    let mut url = endpoint.clone();
    // Graph documents filtering by key ID. Check both IDs against the returned records as well.
    url.query_pairs_mut().append_pair("$filter", &format!("keyId eq '{key_id}'"));

    let mut last_used_at = None;
    for page_number in 1..=MAX_CREDENTIAL_ACTIVITY_PAGES {
        let mut response = client
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await
            .context("Microsoft Graph credential activity request failed")?;
        let status = response.status();
        ensure!(status.is_success(), "Microsoft Graph credential activity returned HTTP {status}");

        let mut bytes = Vec::new();
        while let Some(chunk) =
            response.chunk().await.context("Could not read credential activity")?
        {
            ensure!(
                chunk.len() <= MAX_CREDENTIAL_ACTIVITY_BYTES.saturating_sub(bytes.len()),
                "Microsoft Graph credential activity response exceeded its size limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        let page: JsonValue = serde_json::from_slice(&bytes)
            .context("Invalid Microsoft Graph credential activity JSON")?;
        // The documented filtered result can be a single object or an OData collection.
        let records = page["value"].as_array().map_or(std::slice::from_ref(&page), Vec::as_slice);
        let matches_guid = |value: &JsonValue, expected| {
            value.as_str().and_then(|value| Uuid::parse_str(value).ok()) == Some(expected)
        };
        let page_last_used = records
            .iter()
            .filter(|record| {
                matches_guid(&record["appId"], app_id)
                    && matches_guid(&record["keyId"], key_id)
                    && matches!(record["keyType"].as_str(), Some("clientSecret" | "secret"))
            })
            .filter_map(|record| record["signInActivity"]["lastSignInDateTime"].as_str())
            .filter_map(crate::util::parse_rfc3339_timestamp)
            .filter(|date| date.as_second() < activity_before.as_second())
            .max();
        last_used_at = last_used_at.max(page_last_used);

        let Some(next_link) = page["@odata.nextLink"].as_str() else {
            break;
        };
        if page_number == MAX_CREDENTIAL_ACTIVITY_PAGES {
            debug!("Microsoft Graph credential activity reached its page limit");
            break;
        }
        url = endpoint
            .join(next_link)
            .context("Invalid Microsoft Graph credential activity page URL")?;
        ensure_same_origin(&endpoint, &url, "Microsoft Graph credential activity")?;
        ensure!(
            url.path() == endpoint.path() && url.username().is_empty() && url.password().is_none(),
            "Microsoft Graph credential activity page URL left the reports endpoint"
        );
    }

    Ok(last_used_at.map(crate::util::format_rfc3339_auto_si))
}

async fn request_client_token(
    client: &Client,
    authority_host: &str,
    tenant_id: &str,
    client_id: &str,
    client_secret: &str,
    scope: &str,
) -> Result<String> {
    let url = append_url(authority_host, &format!("{tenant_id}/oauth2/v2.0/token"))?;
    let response = client
        .post(url)
        .form(&[
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("scope", scope),
            ("grant_type", "client_credentials"),
        ])
        .send()
        .await
        .context("Azure OAuth2 token request failed")?;
    let bytes = read_ok_response_bytes(response, "Azure OAuth2 token request").await?;
    let val = super::parse_json_value(&bytes, "Azure OAuth2 token request returned invalid JSON")?;
    val_string(&val, "access_token")
        .ok_or_else(|| anyhow!("Azure OAuth2 token request returned invalid JSON"))
}

fn default_scope(base_url: &str) -> String {
    format!("{}/.default", base_url.trim_end_matches('/'))
}

fn decode_token_claims(token: &str) -> TokenClaims {
    let Some(payload) = token.split('.').nth(1) else {
        return TokenClaims::default();
    };
    let decoded = URL_SAFE_NO_PAD.decode(payload).or_else(|_| URL_SAFE.decode(payload));
    let Ok(decoded) = decoded else {
        return TokenClaims::default();
    };
    let Ok(value) = serde_json::from_slice::<JsonValue>(&decoded) else {
        return TokenClaims::default();
    };

    TokenClaims {
        audience: json_string(&value, &["aud"]),
        tenant_id: json_string(&value, &["tid", "tenant_id"]),
        object_id: json_string(&value, &["oid"]),
        client_id: json_string(&value, &["appid", "azp", "client_id"]),
        subject: json_string(&value, &["sub"]),
        name: json_string(&value, &["name"]),
        username: json_string(&value, &["preferred_username", "upn", "unique_name"]),
        token_type: json_string(&value, &["idtyp"]),
        version: json_string(&value, &["ver"]),
        scopes: json_string(&value, &["scp"])
            .map(|scope| scope.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default(),
        roles: json_string_array(&value, "roles"),
        groups: json_string_array(&value, "groups"),
        directory_roles: json_string_array(&value, "wids"),
        expires_at: value.get("exp").and_then(JsonValue::as_i64),
    }
}

fn json_string(value: &JsonValue, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        value
            .get(*key)
            .and_then(JsonValue::as_str)
            .map(str::to_string)
            .filter(|value| !value.is_empty())
    })
}

fn json_string_array(value: &JsonValue, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_str)
        .map(str::to_string)
        .collect()
}

fn is_management_audience(audience: &str) -> bool {
    let audience = audience.trim_end_matches('/');
    audience.eq_ignore_ascii_case("https://management.azure.com")
        || audience.eq_ignore_ascii_case("https://management.core.windows.net")
}

#[derive(Default)]
struct GraphMapping {
    principal: Option<GraphPrincipal>,
    organization: Option<GraphOrganization>,
    memberships: Vec<GraphDirectoryObject>,
    resources: Vec<ResourceExposure>,
}

async fn map_graph_access(
    client: &Client,
    graph_base_url: &str,
    access_token: &str,
    claims: &TokenClaims,
    risk_notes: &mut Vec<String>,
) -> GraphMapping {
    let mut mapping = GraphMapping::default();
    let object_id = claims.object_id.as_deref();
    let principal_path = if claims.is_application() {
        object_id.map(|id| {
            format!(
                "v1.0/servicePrincipals/{id}?$select=id,appId,displayName,servicePrincipalType,\
                 accountEnabled,appOwnerOrganizationId"
            )
        })
    } else {
        Some(
            "v1.0/me?$select=id,displayName,userPrincipalName,mail,userType,accountEnabled"
                .to_string(),
        )
    };

    if let Some(path) = principal_path {
        match bearer_get_path_json(
            client,
            graph_base_url,
            access_token,
            &path,
            "Microsoft Graph request",
        )
        .await
        {
            Ok(val) => {
                let principal = GraphPrincipal::from_value(&val);
                let display_name = principal
                    .display_name
                    .clone()
                    .or(principal.user_principal_name.clone())
                    .or(principal.app_id.clone())
                    .unwrap_or_else(|| principal.id.clone());
                let mut metadata = Vec::new();
                if let Some(kind) =
                    principal.service_principal_type.as_deref().or(principal.user_type.as_deref())
                {
                    metadata.push(format!("type:{kind}"));
                }
                if let Some(enabled) = principal.account_enabled {
                    metadata.push(format!("account_enabled:{enabled}"));
                }
                if let Some(owner_tenant) = principal.app_owner_organization_id.as_deref() {
                    metadata.push(format!("app_owner_tenant:{owner_tenant}"));
                }
                mapping.resources.push(ResourceExposure {
                    resource_type: if claims.is_application() {
                        "entra_service_principal".into()
                    } else {
                        "entra_user".into()
                    },
                    name: display_name,
                    permissions: metadata,
                    risk: severity_to_str(Severity::High).into(),
                    reason: "Microsoft Graph resolved the authenticated Entra principal".into(),
                });
                mapping.principal = Some(principal);
            }
            Err(err) => {
                warn!("Azure access-map: Graph principal lookup failed: {err}");
                risk_notes.push(format!("Microsoft Graph principal lookup failed: {err}"));
            }
        }
    } else {
        risk_notes.push(
            "Access token did not expose an object ID; service-principal lookup was skipped".into(),
        );
    }

    match graph_get_collection_values(
        client,
        graph_base_url,
        access_token,
        "v1.0/organization?$select=id,displayName",
        risk_notes,
    )
    .await
    {
        Ok(organizations) => {
            if let Some(organization) = organizations.first().map(GraphOrganization::from_value) {
                mapping.resources.push(ResourceExposure {
                    resource_type: "entra_tenant".into(),
                    name: organization
                        .display_name
                        .clone()
                        .unwrap_or_else(|| organization.id.clone()),
                    permissions: claims.permissions(),
                    risk: severity_to_str(Severity::High).into(),
                    reason: "Microsoft Entra tenant reachable through Microsoft Graph".into(),
                });
                mapping.organization = Some(organization);
            }
        }
        Err(err) => {
            warn!("Azure access-map: Graph organization lookup failed: {err}");
            risk_notes.push(format!("Microsoft Graph tenant lookup was restricted: {err}"));
        }
    }

    let membership_path = if claims.is_application() {
        object_id.map(|id| {
            format!("v1.0/servicePrincipals/{id}/transitiveMemberOf?$select=id,displayName")
        })
    } else {
        Some("v1.0/me/transitiveMemberOf?$select=id,displayName".to_string())
    };
    if let Some(path) = membership_path {
        match graph_get_collection_values(client, graph_base_url, access_token, &path, risk_notes)
            .await
        {
            Ok(values) => {
                let memberships: Vec<GraphDirectoryObject> =
                    values.iter().map(GraphDirectoryObject::from_value).collect();
                for membership in &memberships {
                    let is_role = membership
                        .odata_type
                        .as_deref()
                        .is_some_and(|kind| kind.ends_with("directoryRole"));
                    mapping.resources.push(ResourceExposure {
                        resource_type: if is_role {
                            "entra_directory_role".into()
                        } else {
                            "entra_group".into()
                        },
                        name: membership
                            .display_name
                            .clone()
                            .unwrap_or_else(|| membership.id.clone()),
                        permissions: Vec::new(),
                        risk: severity_to_str(if is_role {
                            Severity::Critical
                        } else {
                            Severity::Medium
                        })
                        .into(),
                        reason: if is_role {
                            "Authenticated principal is transitively assigned this directory role"
                                .into()
                        } else {
                            "Authenticated principal is transitively a member of this Entra group"
                                .into()
                        },
                    });
                }
                mapping.memberships = memberships;
            }
            Err(err) => {
                warn!("Azure access-map: Graph membership lookup failed: {err}");
                risk_notes.push(format!("Microsoft Graph membership lookup was restricted: {err}"));
            }
        }
    }

    if !claims.groups.is_empty() && mapping.memberships.is_empty() {
        risk_notes.push(format!(
            "Token claims expose {} group membership ID(s), but Graph could not resolve names",
            claims.groups.len()
        ));
        for group_id in &claims.groups {
            mapping.resources.push(ResourceExposure {
                resource_type: "entra_group".into(),
                name: group_id.clone(),
                permissions: Vec::new(),
                risk: severity_to_str(Severity::Medium).into(),
                reason: "Group membership was present in the access token claims".into(),
            });
        }
    }
    if !claims.directory_roles.is_empty() {
        risk_notes.push(format!(
            "Token claims expose {} Entra directory role template ID(s)",
            claims.directory_roles.len()
        ));
    }

    mapping
}

async fn graph_get_collection_values(
    client: &Client,
    graph_base_url: &str,
    access_token: &str,
    path: &str,
    limitations: &mut Vec<String>,
) -> Result<Vec<JsonValue>> {
    fetch_paginated_values(
        client,
        graph_base_url,
        access_token,
        path,
        MAX_GRAPH_PAGES,
        "Microsoft Graph",
        "@odata.nextLink",
        limitations,
    )
    .await
}

#[derive(Default)]
struct ArmMapping {
    subscriptions: Vec<ArmSubscription>,
    roles: Vec<RoleBinding>,
    permissions: PermissionSummary,
    resources: Vec<ResourceExposure>,
    policies: Vec<PolicyEvidence>,
}

async fn map_arm_access(
    client: &Client,
    management_base_url: &str,
    access_token: &str,
    rbac_principals: &[RbacPrincipal],
    risk_notes: &mut Vec<String>,
) -> ArmMapping {
    let mut mapping = ArmMapping::default();
    let subscriptions: Vec<ArmSubscription> = match arm_get_collection_values(
        client,
        management_base_url,
        access_token,
        "subscriptions?api-version=2022-12-01",
        risk_notes,
    )
    .await
    {
        Ok(values) => values.iter().map(ArmSubscription::from_value).collect(),
        Err(err) => {
            warn!("Azure access-map: subscription enumeration failed: {err}");
            risk_notes.push(format!("Azure subscription enumeration failed: {err}"));
            return mapping;
        }
    };

    if subscriptions.len() > MAX_SUBSCRIPTIONS {
        risk_notes.push(format!(
            "Azure subscription enumeration was capped at {MAX_SUBSCRIPTIONS} of {} subscriptions",
            subscriptions.len()
        ));
    }
    mapping.subscriptions = subscriptions.into_iter().take(MAX_SUBSCRIPTIONS).collect();
    if rbac_principals.len() > MAX_RBAC_PRINCIPALS {
        risk_notes.push(format!(
            "Azure RBAC lookup was capped at {MAX_RBAC_PRINCIPALS} of {} direct or \
             group-derived principals",
            rbac_principals.len()
        ));
    }
    let rbac_principals: Vec<&RbacPrincipal> =
        rbac_principals.iter().take(MAX_RBAC_PRINCIPALS).collect();

    let mut role_definitions = BTreeMap::<String, ArmRoleDefinition>::new();
    for subscription in &mapping.subscriptions {
        let subscription_name = subscription
            .display_name
            .clone()
            .unwrap_or_else(|| subscription.subscription_id.clone());
        let mut subscription_metadata =
            vec![format!("state:{}", subscription.state.as_deref().unwrap_or("unknown"))];
        if let Some(tenant_id) = subscription.tenant_id.as_deref() {
            subscription_metadata.push(format!("tenant:{tenant_id}"));
        }
        mapping.resources.push(ResourceExposure {
            resource_type: "azure_subscription".into(),
            name: subscription_name,
            permissions: subscription_metadata,
            risk: severity_to_str(Severity::Medium).into(),
            reason: "Subscription is visible through Azure Resource Manager".into(),
        });
        mapping.permissions.read_only.push("Microsoft.Resources/subscriptions/read".into());

        let resource_group_path = format!(
            "subscriptions/{}/resourcegroups?api-version=2021-04-01",
            subscription.subscription_id
        );
        match arm_get_collection_values(
            client,
            management_base_url,
            access_token,
            &resource_group_path,
            risk_notes,
        )
        .await
        {
            Ok(values) => {
                for group in values.iter().map(ArmResourceGroup::from_value) {
                    mapping.resources.push(ResourceExposure {
                        resource_type: "azure_resource_group".into(),
                        name: if group.name.is_empty() { group.id } else { group.name },
                        permissions: group
                            .location
                            .map(|location| vec![format!("location:{location}")])
                            .unwrap_or_default(),
                        risk: severity_to_str(Severity::Medium).into(),
                        reason: format!(
                            "Resource group is visible in subscription {}",
                            subscription.subscription_id
                        ),
                    });
                }
            }
            Err(err) => {
                warn!(
                    "Azure access-map: resource-group enumeration failed for {}: {err}",
                    subscription.subscription_id
                );
                risk_notes.push(format!(
                    "Resource-group enumeration failed for subscription {}: {err}",
                    subscription.subscription_id
                ));
            }
        }

        for rbac_principal in &rbac_principals {
            let role_path = format!(
                "subscriptions/{}/providers/Microsoft.Authorization/roleAssignments?\
                 api-version=2022-04-01&$filter=principalId%20eq%20{}",
                subscription.subscription_id, rbac_principal.id
            );
            let assignments: Vec<ArmRoleAssignment> = match arm_get_collection_values(
                client,
                management_base_url,
                access_token,
                &role_path,
                risk_notes,
            )
            .await
            {
                Ok(values) => values.iter().map(ArmRoleAssignment::from_value).collect(),
                Err(err) => {
                    warn!(
                        "Azure access-map: RBAC enumeration failed for {} via {}: {err}",
                        subscription.subscription_id, rbac_principal.source
                    );
                    risk_notes.push(format!(
                        "Azure RBAC assignment enumeration failed for subscription {} via {}: \
                         {err}",
                        subscription.subscription_id, rbac_principal.source
                    ));
                    continue;
                }
            };

            for assignment in assignments {
                let role_definition_id = assignment.properties.role_definition_id.clone();
                if !role_definition_id.is_empty()
                    && !role_definitions.contains_key(&role_definition_id)
                    && role_definitions.len() < MAX_ROLE_DEFINITIONS
                {
                    match bearer_get_path_json(
                        client,
                        management_base_url,
                        access_token,
                        &format!("{role_definition_id}?api-version=2022-04-01"),
                        "Azure Resource Manager request",
                    )
                    .await
                    {
                        Ok(val) => {
                            role_definitions.insert(
                                role_definition_id.clone(),
                                ArmRoleDefinition::from_value(&val),
                            );
                        }
                        Err(err) => {
                            warn!("Azure access-map: role-definition lookup failed: {err}");
                            risk_notes.push(format!(
                                "Azure role-definition lookup failed for {role_definition_id}: \
                                 {err}"
                            ));
                        }
                    }
                }

                let definition = role_definitions.get(&role_definition_id);
                let role_name =
                    definition.and_then(|value| value.properties.role_name.clone()).unwrap_or_else(
                        || role_definition_id.rsplit('/').next().unwrap_or("unknown").into(),
                    );
                let actions = definition.map(role_definition_permissions).unwrap_or_default();
                let scope = if assignment.properties.scope.is_empty() {
                    format!("/subscriptions/{}", subscription.subscription_id)
                } else {
                    assignment.properties.scope.clone()
                };
                let conditional =
                    assignment.properties.condition.as_ref().is_some_and(|value| !value.is_empty());
                if conditional {
                    let note = "Azure RBAC assignment conditions are present and were not evaluated; reported grants are conditional";
                    if !risk_notes.iter().any(|existing| existing == note) {
                        risk_notes.push(note.into());
                    }
                }
                if let Some(definition) = definition {
                    mapping.policies.push(PolicyEvidence {
                        id: assignment.id.clone(),
                        name: Some(role_name.clone()),
                        kind: "azure_rbac_assignment".into(),
                        attached_to: rbac_principal.id.clone(),
                        attached_via: Some(rbac_principal.source.clone()),
                        scope: Some(scope.clone()),
                        statements: definition
                            .properties
                            .permissions
                            .iter()
                            .enumerate()
                            .map(|(index, permission)| AuthorizationStatement {
                                id: format!("{}:{index}", definition.id),
                                effect: "Allow".into(),
                                actions: permission
                                    .actions
                                    .iter()
                                    .cloned()
                                    .chain(
                                        permission
                                            .data_actions
                                            .iter()
                                            .map(|action| format!("data:{action}")),
                                    )
                                    .collect(),
                                not_actions: permission
                                    .not_actions
                                    .iter()
                                    .cloned()
                                    .chain(
                                        permission
                                            .not_data_actions
                                            .iter()
                                            .map(|action| format!("data:{action}")),
                                    )
                                    .collect(),
                                resources: vec![scope.clone()],
                                condition_keys: if conditional {
                                    vec!["azure_rbac_condition".into()]
                                } else {
                                    Vec::new()
                                },
                                ..Default::default()
                            })
                            .collect(),
                        ..Default::default()
                    });
                }
                classify_arm_role(&role_name, &scope, &actions, &mut mapping.permissions);
                mapping.roles.push(RoleBinding {
                    name: role_name.clone(),
                    source: format!("{scope} via {}", rbac_principal.source),
                    permissions: actions.clone(),
                });
                let mut assignment_permissions = vec![
                    format!("role:{role_name}"),
                    format!("assignment_source:{}", rbac_principal.source),
                ];
                if let Some(principal_type) = assignment.properties.principal_type.as_deref() {
                    assignment_permissions.push(format!("principal_type:{principal_type}"));
                }
                if let Some(assigned_principal) = assignment.properties.principal_id.as_deref() {
                    assignment_permissions.push(format!("principal_id:{assigned_principal}"));
                }
                if !assignment.id.is_empty() {
                    assignment_permissions.push(format!("assignment_id:{}", assignment.id));
                }
                mapping.resources.push(ResourceExposure {
                    resource_type: "azure_rbac_assignment".into(),
                    name: scope,
                    permissions: assignment_permissions,
                    risk: severity_to_str(arm_role_severity(&role_name, &actions)).into(),
                    reason: if rbac_principal.source == "direct principal" {
                        "Direct Azure RBAC assignment for the authenticated principal".into()
                    } else {
                        format!("Azure RBAC assignment inherited through {}", rbac_principal.source)
                    },
                });
            }
        }
    }

    if role_definitions.len() == MAX_ROLE_DEFINITIONS {
        risk_notes.push(format!(
            "Azure role-definition resolution was capped at {MAX_ROLE_DEFINITIONS} definitions"
        ));
    }
    sort_permission_summary(&mut mapping.permissions);
    mapping
}

async fn arm_get_collection_values(
    client: &Client,
    management_base_url: &str,
    access_token: &str,
    path: &str,
    limitations: &mut Vec<String>,
) -> Result<Vec<JsonValue>> {
    fetch_paginated_values(
        client,
        management_base_url,
        access_token,
        path,
        MAX_ARM_PAGES,
        "Azure Resource Manager",
        "nextLink",
        limitations,
    )
    .await
}

#[inline(never)]
async fn bearer_get_path_json(
    client: &Client,
    base_url: &str,
    access_token: &str,
    path: &str,
    operation: &str,
) -> Result<JsonValue> {
    let url = append_url(base_url, path)?;
    let response = client.get(url).bearer_auth(access_token).send().await?;
    let bytes = read_ok_response_bytes(response, operation).await?;
    super::parse_json_value(&bytes, &format!("{operation} returned invalid JSON"))
}

enum PageFetchOutcome {
    Bytes(bytes::Bytes),
    TransportErr(reqwest::Error),
    ResponseErr(anyhow::Error),
}

#[inline(never)]
async fn fetch_collection_page(
    client: &Client,
    base: &Url,
    url: Url,
    access_token: &str,
    service: &str,
) -> Result<PageFetchOutcome> {
    let pagination_label = format!("{service} pagination");
    ensure_same_origin(base, &url, &pagination_label)?;
    let response = match client.get(url).bearer_auth(access_token).send().await {
        Ok(response) => response,
        Err(err) => return Ok(PageFetchOutcome::TransportErr(err)),
    };
    let op_label = format!("{service} collection request");
    match read_ok_response_bytes(response, &op_label).await {
        Ok(bytes) => Ok(PageFetchOutcome::Bytes(bytes)),
        Err(err) => Ok(PageFetchOutcome::ResponseErr(err)),
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
async fn fetch_paginated_values(
    client: &Client,
    base_url: &str,
    access_token: &str,
    path: &str,
    max_pages: usize,
    service: &str,
    next_link_key: &str,
    limitations: &mut Vec<String>,
) -> Result<Vec<JsonValue>> {
    let base = Url::parse(base_url).with_context(|| format!("Invalid {service} base URL"))?;
    let mut next = Some(append_url(base_url, path)?);
    let mut values = Vec::new();
    let parse_err = format!("{service} collection request returned invalid JSON");

    for _ in 0..max_pages {
        let Some(url) = next.take() else {
            break;
        };
        let bytes = match fetch_collection_page(client, &base, url, access_token, service).await? {
            PageFetchOutcome::Bytes(bytes) => bytes,
            PageFetchOutcome::TransportErr(_) if !values.is_empty() => {
                limitations.push(format!(
                    "{service} enumeration is partial: a later page failed in transport"
                ));
                return Ok(values);
            }
            PageFetchOutcome::TransportErr(err) => return Err(err.into()),
            PageFetchOutcome::ResponseErr(_) if !values.is_empty() => {
                limitations.push(format!(
                    "{service} enumeration is partial: a later page failed or returned invalid JSON"
                ));
                return Ok(values);
            }
            PageFetchOutcome::ResponseErr(err) => return Err(err),
        };
        let parsed = super::parse_json_value(&bytes, &parse_err).and_then(|mut val| {
            let obj = val.as_object_mut().ok_or_else(|| anyhow!("{parse_err}"))?;
            let next_link = obj.get(next_link_key).and_then(JsonValue::as_str).map(str::to_string);
            let page_values = match obj.remove("value") {
                None | Some(JsonValue::Null) => Vec::new(),
                Some(JsonValue::Array(arr)) => arr,
                _ => return Err(anyhow!("{parse_err}")),
            };
            Ok((page_values, next_link))
        });
        let (page_values, next_link) = match parsed {
            Ok(parsed) => parsed,
            Err(_) if !values.is_empty() => {
                limitations.push(format!(
                    "{service} enumeration is partial: a later page failed or returned invalid JSON"
                ));
                return Ok(values);
            }
            Err(err) => return Err(err),
        };
        values.extend(page_values);
        next = match next_link {
            Some(value) => Some(
                Url::parse(&value)
                    .or_else(|_| append_url(base_url, &value))
                    .with_context(|| format!("{service} returned an invalid pagination URL"))?,
            ),
            None => None,
        };
    }

    if next.is_some() {
        limitations
            .push(format!("{service} enumeration was capped at {max_pages} pages for {path}"));
    }
    Ok(values)
}

#[inline(never)]
async fn read_ok_response_bytes(
    response: reqwest::Response,
    operation: &str,
) -> Result<bytes::Bytes> {
    let status = response.status();
    if !status.is_success() {
        bail!("{operation} failed with HTTP {status}");
    }
    response.bytes().await.with_context(|| format!("{operation} returned invalid JSON"))
}

fn append_url(base_url: &str, path: &str) -> Result<Url> {
    let mut base = base_url.trim_end_matches('/').to_string();
    base.push('/');
    let base = Url::parse(&base).with_context(|| format!("Invalid Azure API URL: {base_url}"))?;
    base.join(path.trim_start_matches('/'))
        .with_context(|| format!("Invalid Azure API path: {path}"))
}

fn ensure_same_origin(base: &Url, next: &Url, operation: &str) -> Result<()> {
    if base.scheme() != next.scheme()
        || base.host_str() != next.host_str()
        || base.port_or_known_default() != next.port_or_known_default()
    {
        bail!("{operation} returned a pagination URL on a different origin");
    }
    Ok(())
}

fn classify_graph_permission(permission: &str, summary: &mut PermissionSummary) {
    let normalized = permission.to_ascii_lowercase();
    if [
        "rolemanagement.readwrite.directory",
        "approleassignment.readwrite.all",
        "delegatedpermissiongrant.readwrite.all",
        "directory.readwrite.all",
        "application.readwrite.all",
        "application.readwrite.ownedby",
    ]
    .iter()
    .any(|value| normalized == *value)
    {
        summary.privilege_escalation.push(permission.to_string());
    } else if normalized.starts_with("policy.readwrite.")
        || normalized.starts_with("privilegedaccess.readwrite.")
    {
        summary.admin.push(permission.to_string());
    } else if normalized.contains(".readwrite")
        || normalized.ends_with(".write")
        || normalized.ends_with(".send")
        || normalized.contains("fullcontrol")
        || normalized.starts_with("devicemanagement")
    {
        summary.risky.push(permission.to_string());
    } else if normalized.contains(".read")
        || matches!(normalized.as_str(), "openid" | "profile" | "email" | "offline_access")
    {
        summary.read_only.push(permission.to_string());
    } else {
        summary.risky.push(permission.to_string());
    }
}

fn role_definition_permissions(definition: &ArmRoleDefinition) -> Vec<String> {
    let mut actions = Vec::new();
    for permission in &definition.properties.permissions {
        actions.extend(
            permission
                .actions
                .iter()
                .filter(|action| {
                    !permission
                        .not_actions
                        .iter()
                        .any(|excluded| arm_action_matches(excluded, action))
                })
                .cloned(),
        );
        actions.extend(
            permission
                .data_actions
                .iter()
                .filter(|action| {
                    !permission
                        .not_data_actions
                        .iter()
                        .any(|excluded| arm_action_matches(excluded, action))
                })
                .map(|action| format!("data:{action}")),
        );
    }
    if !definition.id.is_empty() {
        actions.push(format!("role_definition:{}", definition.id));
    }
    sort_dedup(&mut actions);
    actions
}

fn arm_action_matches(pattern: &str, action: &str) -> bool {
    let pattern = format!("(?i)^{}$", regex::escape(pattern).replace("\\*", ".*"));
    regex::Regex::new(&pattern).is_ok_and(|regex| regex.is_match(action))
}

fn classify_arm_role(
    role_name: &str,
    scope: &str,
    actions: &[String],
    summary: &mut PermissionSummary,
) {
    let permission = format!("azure_rbac:{role_name}@{scope}");
    let normalized_name = role_name.to_ascii_lowercase();
    let normalized_actions: Vec<String> =
        actions.iter().map(|action| action.to_ascii_lowercase()).collect();
    let can_assign_roles = normalized_actions.iter().any(|action| {
        action.contains("microsoft.authorization/roleassignments/write")
            || action.contains("microsoft.authorization/roledefinitions/write")
    });
    if can_assign_roles {
        summary.privilege_escalation.push(permission);
    } else if matches!(
        normalized_name.as_str(),
        "owner" | "user access administrator" | "role based access control administrator"
    ) {
        summary.admin.push(permission);
    } else if normalized_name.contains("contributor")
        || normalized_actions.iter().any(|action| {
            action == "*"
                || action.ends_with("/write")
                || action.ends_with("/delete")
                || action.starts_with("data:")
        })
    {
        summary.risky.push(permission);
    } else {
        summary.read_only.push(permission);
    }
}

fn arm_role_severity(role_name: &str, actions: &[String]) -> Severity {
    let mut summary = PermissionSummary::default();
    classify_arm_role(role_name, "scope", actions, &mut summary);
    if !summary.admin.is_empty() || !summary.privilege_escalation.is_empty() {
        Severity::Critical
    } else if !summary.risky.is_empty() {
        Severity::High
    } else {
        Severity::Medium
    }
}

fn merge_permissions(target: &mut PermissionSummary, source: PermissionSummary) {
    target.admin.extend(source.admin);
    target.privilege_escalation.extend(source.privilege_escalation);
    target.risky.extend(source.risky);
    target.read_only.extend(source.read_only);
    sort_permission_summary(target);
}

fn sort_permission_summary(summary: &mut PermissionSummary) {
    sort_dedup(&mut summary.admin);
    sort_dedup(&mut summary.privilege_escalation);
    sort_dedup(&mut summary.risky);
    sort_dedup(&mut summary.read_only);
}

fn sort_dedup(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

fn derive_enterprise_severity(
    permissions: &PermissionSummary,
    memberships: &[GraphDirectoryObject],
    arm: &ArmMapping,
) -> Severity {
    let has_directory_role = memberships.iter().any(|membership| {
        membership.odata_type.as_deref().is_some_and(|kind| kind.ends_with("directoryRole"))
    });
    if !permissions.admin.is_empty()
        || !permissions.privilege_escalation.is_empty()
        || has_directory_role
    {
        Severity::Critical
    } else if !permissions.risky.is_empty() || !arm.roles.is_empty() {
        Severity::High
    } else if !permissions.read_only.is_empty() || !arm.subscriptions.is_empty() {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn format_timestamp(timestamp: i64) -> Option<String> {
    Timestamp::from_second(timestamp).ok().map(crate::util::format_rfc3339_secs)
}

fn push_storage_resources(
    resources: &mut Vec<ResourceExposure>,
    items: Vec<String>,
    service: StorageService,
    success_reason: &str,
    fallback_reason: &str,
) {
    if items.is_empty() {
        resources.push(ResourceExposure {
            resource_type: service.resource_type().into(),
            name: String::new(),
            permissions: vec!["storage:*".into()],
            risk: "critical".into(),
            reason: fallback_reason.into(),
        });
        return;
    }

    for item in items {
        resources.push(ResourceExposure {
            resource_type: service.resource_type().into(),
            name: item,
            permissions: vec!["storage:*".into()],
            risk: "critical".into(),
            reason: success_reason.into(),
        });
    }
}

const MAX_STORAGE_LIST_PAGES: usize = 100;
const MAX_STORAGE_LIST_ITEMS: usize = 10_000;

async fn list_service_items(
    storage_account: &str,
    storage_key: &str,
    service: StorageService,
) -> Result<Vec<String>> {
    let mut items = std::collections::BTreeSet::new();
    let mut seen_markers = std::collections::HashSet::new();
    let mut marker: Option<String> = None;
    let client = super::build_http_client("Azure storage", Some(20))?;

    for _page in 0..MAX_STORAGE_LIST_PAGES {
        let now_rfc = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_rfc9110_string(&Timestamp::now())?;
        let mut url = reqwest::Url::parse(&format!(
            "https://{account}.{suffix}/",
            account = storage_account,
            suffix = service.endpoint_suffix()
        ))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("comp", "list");
            if let Some(marker_value) = marker.as_deref() {
                query.append_pair("marker", marker_value);
            }
        }

        let canon_headers = format!("x-ms-date:{now_rfc}\nx-ms-version:2023-11-03\n");
        let mut canon_resource = format!("/{account}/\ncomp:list", account = storage_account);
        if let Some(marker_value) = marker.as_deref() {
            canon_resource.push_str(&format!("\nmarker:{marker_value}"));
        }
        let string_to_sign = format!(
            "GET\n\n\n\n\n\n\n\n\n\n\n\n{headers}{resource}",
            headers = canon_headers,
            resource = canon_resource
        );

        let key_bytes = b64.decode(storage_key)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&key_bytes)
            .map_err(|_| anyhow!("invalid key length"))?;
        mac.update(string_to_sign.as_bytes());
        let signature = b64.encode(mac.finalize().into_bytes());

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-ms-date", HeaderValue::from_str(&now_rfc)?);
        headers.insert("x-ms-version", HeaderValue::from_static("2023-11-03"));
        headers.insert(
            "Authorization",
            HeaderValue::from_str(&format!(
                "SharedKey {account}:{sig}",
                account = storage_account,
                sig = signature
            ))?,
        );

        let resp = client.get(url).headers(headers).send().await?;
        let status = resp.status();
        let body_bytes = super::read_bounded_response_bytes(
            resp,
            super::MAX_ACCESS_MAP_RESPONSE_BYTES,
            "Azure Storage list response",
        )
        .await?;
        let body_txt = String::from_utf8_lossy(&body_bytes);

        if !status.is_success() {
            return Err(anyhow!(
                "Azure Storage list {} failed (HTTP {}): {}",
                service.display_name(),
                status,
                body_txt
            ));
        }

        let mut reader = Reader::from_str(&body_txt);
        reader.config_mut().trim_text(true);
        let mut buf = Vec::new();
        let mut next_marker: Option<String> = None;

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Eof) => break,
                Ok(Event::Start(e)) if e.name().as_ref().eq_ignore_ascii_case("name") => {
                    let text = reader.read_text(e.name())?;
                    let name = text.into_inner().into_owned();
                    if !name.is_empty() && items.len() < MAX_STORAGE_LIST_ITEMS {
                        items.insert(name);
                    }
                }
                Ok(Event::Start(e)) if e.name().as_ref().eq_ignore_ascii_case("nextmarker") => {
                    let text = reader.read_text(e.name())?;
                    let value = text.into_inner().into_owned();
                    if !value.trim().is_empty() {
                        next_marker = Some(value);
                    }
                }
                Err(e) => return Err(anyhow!("XML parse error: {e}")),
                _ => {}
            }
            buf.clear();
        }

        if items.len() >= MAX_STORAGE_LIST_ITEMS {
            break;
        }
        let Some(next) = next_marker else {
            break;
        };
        if !seen_markers.insert(next.clone()) {
            break;
        }
        marker = Some(next);
    }

    Ok(items.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, header, method, path, query_param},
    };

    use super::*;

    fn fake_jwt(payload: JsonValue) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
        format!("{header}.{payload}.{}", "signaturebytes01234567890123456789")
    }

    #[test]
    fn rbac_exclusions_remove_explicit_actions_without_dropping_other_grants() {
        let definition = ArmRoleDefinition::from_value(&json!({
            "permissions": [],
            "properties": { "permissions": [
                { "actions": ["Microsoft.Authorization/roleAssignments/write", "Microsoft.Resources/subscriptions/read"], "notActions": ["Microsoft.Authorization/*"] },
                { "actions": ["Microsoft.Authorization/roleAssignments/write"] }
            ] }
        }));
        let actions = role_definition_permissions(&definition);
        assert!(actions.contains(&"Microsoft.Resources/subscriptions/read".into()));
        assert!(actions.contains(&"Microsoft.Authorization/roleAssignments/write".into()));
        let blocked = ArmRoleDefinition::from_value(
            &json!({ "properties": { "permissions": [{ "actions": ["Microsoft.Authorization/roleAssignments/write"], "notActions": ["Microsoft.Authorization/*"] }] } }),
        );
        assert!(role_definition_permissions(&blocked).is_empty());
    }

    #[test]
    fn assessment_distinguishes_real_data_roles_from_management_reader() {
        for (name, action, data_action, risk, legacy) in [
            (
                "Storage Blob Data Owner",
                "Microsoft.Storage/storageAccounts/blobServices/containers/*",
                Some((
                    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*",
                    "sensitive_read",
                )),
                "high",
                "high",
            ),
            (
                "Key Vault Secrets Officer",
                "Microsoft.KeyVault/vaults/read",
                Some(("Microsoft.KeyVault/vaults/secrets/*", "sensitive_read")),
                "high",
                "high",
            ),
            (
                "Key Vault Administrator",
                "Microsoft.KeyVault/vaults/read",
                Some(("Microsoft.KeyVault/vaults/*", "sensitive_read")),
                "high",
                "high",
            ),
            (
                "Key Vault Reader",
                "Microsoft.KeyVault/vaults/read",
                Some(("Microsoft.KeyVault/vaults/*/read", "unclassified")),
                "low",
                "high", // Retain the provider's legacy severity, not value-read evidence.
            ),
            ("Reader", "*/read", None, "unknown", "medium"),
            ("Owner", "*", None, "critical", "critical"),
        ] {
            let definition = ArmRoleDefinition::from_value(&json!({
                "properties": { "roleName": name, "permissions": [{
                    "actions": [action], "dataActions": data_action.into_iter().map(|(action, _)| action).collect::<Vec<_>>()
                }] }
            }));
            // Exercise the actual provider projection, not hand-written,
            // unprefixed strings that these Azure roles never emit.
            let actions = role_definition_permissions(&definition);
            let mut result = super::super::build_failed_result(
                "azure",
                "fixture-principal",
                anyhow::anyhow!("fixture"),
            );
            result.identity.access_type = "service_principal".into();
            result.risk_notes.clear();
            result.severity = arm_role_severity(name, &actions);
            classify_arm_role(name, "/subscriptions/fixture", &actions, &mut result.permissions);
            result.roles.push(RoleBinding {
                name: name.into(),
                source: "/subscriptions/fixture via direct principal".into(),
                permissions: actions,
            });
            super::super::assessment::attach(&mut result);
            let assessment = result
                .provider_metadata
                .as_ref()
                .unwrap()
                .authorization_evidence
                .as_ref()
                .unwrap()
                .assessment
                .as_ref()
                .unwrap();
            assert_eq!(assessment.capability_risk, risk, "{name}");
            assert_eq!(assessment.legacy_severity, legacy, "{name}");
            if let Some((data_action, expected_category)) = data_action {
                assert!(
                    assessment.capabilities.iter().any(|capability| {
                        capability.permission == format!("data:{data_action}")
                            && capability.category == expected_category
                    }),
                    "{name}: {assessment:?}"
                );
            } else if name == "Reader" {
                assert!(
                    assessment
                        .capabilities
                        .iter()
                        .all(|capability| { capability.category == "unclassified" })
                );
            }
        }
    }

    #[tokio::test]
    async fn collection_keeps_earlier_pages_when_later_read_is_denied() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path("/graph/v1.0/organization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{ "id": "tenant" }], "@odata.nextLink": format!("{}/graph/denied", server.uri()) })))
            .mount(&server).await;
        Mock::given(method("GET"))
            .and(path("/graph/denied"))
            .respond_with(ResponseTemplate::new(403).set_body_string("private-provider-response"))
            .mount(&server)
            .await;
        let mut limitations = Vec::new();
        let values = graph_get_collection_values(
            &Client::new(),
            &format!("{}/graph", server.uri()),
            "token",
            "v1.0/organization",
            &mut limitations,
        )
        .await
        .unwrap();
        assert_eq!(values.len(), 1);
        assert!(limitations.iter().any(|note| note.contains("partial")));
        assert!(!limitations.join(" ").contains("private-provider-response"));
    }

    #[tokio::test]
    async fn collection_caps_are_reported_with_partial_results() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path("/graph/v1.0/organization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{ "id": "tenant" }], "@odata.nextLink": format!("{}/graph/v1.0/organization", server.uri()) })))
            .expect(MAX_GRAPH_PAGES as u64).mount(&server).await;
        let mut limitations = Vec::new();
        let values = graph_get_collection_values(
            &Client::new(),
            &format!("{}/graph", server.uri()),
            "token",
            "v1.0/organization",
            &mut limitations,
        )
        .await
        .unwrap();
        assert_eq!(values.len(), MAX_GRAPH_PAGES);
        assert!(limitations.iter().any(|note| note.contains("capped")));
    }

    #[test]
    fn parses_azure_cli_service_principal_aliases() {
        let credential = parse_azure_credentials(
            r#"{
                "appId": "12345678-90ab-4cde-8f01-234567890abc",
                "password": "secret-value",
                "tenant": "11111111-2222-4333-8444-555555555555",
                "clientSecretId": "83F45296-FB8F-4AAA-A399-AC51084E02B7"
            }"#,
        )
        .unwrap();

        let AzureCredential::Enterprise(config) = credential else {
            panic!("expected enterprise credential");
        };
        assert_eq!(config.client_id.as_deref(), Some("12345678-90ab-4cde-8f01-234567890abc"));
        assert_eq!(config.client_secret.as_deref(), Some("secret-value"));
        assert_eq!(config.tenant_id.as_deref(), Some("11111111-2222-4333-8444-555555555555"));
        assert_eq!(
            config.client_secret_id,
            Some(Uuid::parse_str("83f45296-fb8f-4aaa-a399-ac51084e02b7").unwrap())
        );
    }

    #[test]
    fn routes_management_audience_tokens_to_arm() {
        let token = fake_jwt(json!({
            "aud": "https://management.azure.com/",
            "tid": "tenant",
            "oid": "principal"
        }));
        let credential =
            parse_azure_credentials(&json!({ "access_token": token }).to_string()).unwrap();

        let AzureCredential::Enterprise(config) = credential else {
            panic!("expected enterprise credential");
        };
        assert!(config.graph_access_token.is_none());
        assert!(config.management_access_token.is_some());
    }

    #[tokio::test]
    async fn activity_page_cap_preserves_latest_matching_prior_use() {
        let server = MockServer::start().await;
        let app_id = Uuid::from_u128(1);
        let key_id = Uuid::from_u128(2);
        let route = format!("/{CREDENTIAL_ACTIVITY_PATH}");
        let cutoff = "2026-01-02T08:00:00.500Z".parse::<Timestamp>().unwrap();
        let record = |date: &str| {
            json!({
                "appId": app_id.to_string(),
                "keyId": key_id.to_string(),
                "keyType": "clientSecret",
                "signInActivity": { "lastSignInDateTime": date },
            })
        };
        for (page, date) in
            [(1, "2026-01-01T08:00:00Z"), (2, "2026-01-02T07:00:00Z"), (3, "2026-01-02T08:00:00Z")]
        {
            let request = Mock::given(method("GET")).and(path(&route));
            let request = if page == 1 {
                request.and(query_param("$filter", format!("keyId eq '{key_id}'")))
            } else {
                request.and(query_param("page", page.to_string()))
            };
            request
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "value": [record(date)],
                    "@odata.nextLink": format!("{}{route}?page={}", server.uri(), page + 1),
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        let date = read_client_secret_activity(
            &Client::new(),
            &server.uri(),
            "test-token",
            app_id,
            key_id,
            cutoff,
        )
        .await
        .unwrap();
        assert_eq!(date.as_deref(), Some("2026-01-02T07:00:00Z"));
        assert_eq!(server.received_requests().await.unwrap().len(), MAX_CREDENTIAL_ACTIVITY_PAGES);
    }

    #[tokio::test]
    async fn activity_observer_uses_configured_graph_without_mapping_with_observer_token() {
        let server = MockServer::start().await;
        let tenant_id = "11111111-2222-4333-8444-555555555555";
        let client_id = "12345678-90ab-4cde-8f01-234567890abc";
        let key_id = "83f45296-fb8f-4aaa-a399-ac51084e02b7";
        let observer_path = "/graph/beta/reports/appCredentialSignInActivities";
        let graph_base_url = format!("{}/graph", server.uri());
        let token_path = format!("/{tenant_id}/oauth2/v2.0/token");
        let graph_token = fake_jwt(json!({"appid": client_id, "idtyp": "app"}));
        Mock::given(method("GET"))
            .and(path(observer_path))
            .and(header("authorization", "Bearer observer-token"))
            .and(query_param("$filter", format!("keyId eq '{key_id}'")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appId": client_id,
                "keyId": key_id,
                "keyType": "clientSecret",
                "signInActivity": {"lastSignInDateTime": "2026-01-01T03:04:05Z"},
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(&token_path))
            .and(body_string_contains("client_secret=secret-value"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": graph_token
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403))
            .with_priority(10)
            .mount(&server)
            .await;

        let AzureCredential::Enterprise(config) = parse_azure_credentials(
            &json!({
                "tenant_id": tenant_id,
                "client_id": client_id,
                "client_secret": "secret-value",
                "client_secret_id": key_id,
                "graph_activity_access_token": "observer-token",
                "authority_host": server.uri(),
                "graph_base_url": graph_base_url,
                "management_access_token": "management-token",
                "management_base_url": server.uri(),
            })
            .to_string(),
        )
        .unwrap() else {
            panic!("expected enterprise credential");
        };
        let result = map_enterprise_access(config, Timestamp::now()).await.unwrap();
        assert_eq!(result.identity.account_id.as_deref(), Some(client_id));
        assert_eq!(
            result.token_details.unwrap().last_used_at.as_deref(),
            Some("2026-01-01T03:04:05Z")
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].url.path(), observer_path);
        assert_eq!(requests[1].url.path(), token_path);
        assert!(!requests.iter().skip(1).any(|request| {
            request
                .headers
                .get("authorization")
                .is_some_and(|value| value == "Bearer observer-token")
        }));
        assert!(!requests.iter().skip(1).any(|request| request.url.path() == observer_path));
    }

    #[test]
    fn classifies_graph_privilege_escalation_permissions() {
        let mut permissions = PermissionSummary::default();
        classify_graph_permission("Application.ReadWrite.All", &mut permissions);
        classify_graph_permission("User.Read.All", &mut permissions);
        classify_graph_permission("Mail.Send", &mut permissions);

        assert_eq!(permissions.privilege_escalation, vec!["Application.ReadWrite.All".to_string()]);
        assert_eq!(permissions.read_only, vec!["User.Read.All".to_string()]);
        assert_eq!(permissions.risky, vec!["Mail.Send".to_string()]);
    }

    #[test]
    fn classifies_rbac_role_assignment_write_as_privilege_escalation() {
        let mut permissions = PermissionSummary::default();
        classify_arm_role(
            "Custom IAM Operator",
            "/subscriptions/sub",
            &["Microsoft.Authorization/roleAssignments/write".into()],
            &mut permissions,
        );

        assert_eq!(
            permissions.privilege_escalation,
            vec!["azure_rbac:Custom IAM Operator@/subscriptions/sub".to_string()]
        );
    }

    #[tokio::test]
    async fn maps_entra_graph_and_arm_access_from_client_credentials() {
        let server = MockServer::start().await;
        let tenant_id = "11111111-2222-4333-8444-555555555555";
        let client_id = "12345678-90ab-4cde-8f01-234567890abc";
        let key_id = "83f45296-fb8f-4aaa-a399-ac51084e02b7";
        let principal_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let graph_base_url = format!("{}/graph", server.uri());
        let management_base_url = format!("{}/management", server.uri());
        let graph_token = fake_jwt(json!({
            "aud": graph_base_url,
            "tid": tenant_id,
            "oid": principal_id,
            "appid": client_id,
            "idtyp": "app",
            "ver": "2.0",
            "roles": ["Directory.ReadWrite.All", "User.Read.All"],
            "exp": 4102444800_i64
        }));
        let management_token = fake_jwt(json!({
            "aud": management_base_url,
            "tid": tenant_id,
            "oid": principal_id,
            "appid": client_id,
            "idtyp": "app",
            "ver": "2.0",
            "exp": 4102444800_i64
        }));

        Mock::given(method("POST"))
            .and(path(format!("/{tenant_id}/oauth2/v2.0/token")))
            .and(body_string_contains("graph%2F.default"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": &graph_token
            })))
            .mount(&server)
            .await;
        let activity_path = "/graph/beta/reports/appCredentialSignInActivities";
        let activity = |app: &str, key: &str, kind: &str, date: &str| {
            json!({"appId": app, "keyId": key, "keyType": kind,
                   "signInActivity": {"lastSignInDateTime": date}})
        };
        Mock::given(method("GET"))
            .and(path(activity_path))
            .and(header("Authorization", format!("Bearer {graph_token}")))
            .and(query_param("$filter", format!("keyId eq '{key_id}'")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    activity(client_id, key_id, "clientSecret", "2024-05-01T01:02:03Z"),
                    activity(principal_id, key_id, "clientSecret", "2024-06-01T01:02:03Z"),
                    activity(client_id, principal_id, "clientSecret", "2024-06-01T01:02:03Z"),
                    activity(client_id, key_id, "certificate", "2024-06-01T01:02:03Z"),
                ],
                "@odata.nextLink": format!("{}{activity_path}?$skiptoken=test", server.uri()),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(activity_path))
            .and(query_param("$skiptoken", "test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(activity(
                client_id,
                &key_id.to_uppercase(),
                "secret",
                "2024-05-02T01:02:03-01:00",
            )))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/{tenant_id}/oauth2/v2.0/token")))
            .and(body_string_contains("management%2F.default"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": management_token
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/graph/v1.0/servicePrincipals/{principal_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": principal_id,
                "appId": client_id,
                "displayName": "Kingfisher Enterprise App",
                "servicePrincipalType": "Application",
                "accountEnabled": true,
                "appOwnerOrganizationId": tenant_id
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/graph/v1.0/organization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{
                    "id": tenant_id,
                    "displayName": "Contoso"
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/graph/v1.0/servicePrincipals/{principal_id}/transitiveMemberOf")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{
                    "id": "group-id",
                    "displayName": "Production Operators",
                    "@odata.type": "#microsoft.graph.group"
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/management/subscriptions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{
                    "subscriptionId": "sub-123",
                    "displayName": "Production",
                    "state": "Enabled",
                    "tenantId": tenant_id
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/management/subscriptions/sub-123/resourcegroups"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{
                    "id": "/subscriptions/sub-123/resourceGroups/payments",
                    "name": "payments",
                    "location": "westus2"
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/management/subscriptions/sub-123/providers/Microsoft.Authorization/roleAssignments",
            ))
            .and(query_param(
                "$filter",
                format!("principalId eq {principal_id}"),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{
                    "id": "/subscriptions/sub-123/providers/Microsoft.Authorization/roleAssignments/ra-1",
                    "properties": {
                        "roleDefinitionId": "/subscriptions/sub-123/providers/Microsoft.Authorization/roleDefinitions/role-1",
                        "scope": "/subscriptions/sub-123",
                        "principalId": principal_id,
                        "principalType": "ServicePrincipal",
                        "condition": "private-condition-value"
                    }
                }, {
                    "id": "/subscriptions/sub-123/providers/Microsoft.Authorization/roleAssignments/ra-2",
                    "properties": {
                        "roleDefinitionId": "/subscriptions/sub-123/providers/Microsoft.Authorization/roleDefinitions/role-1",
                        "scope": "/subscriptions/sub-123/resourceGroups/payments",
                        "principalId": principal_id,
                        "condition": "another-private-condition"
                    }
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/management/subscriptions/sub-123/providers/Microsoft.Authorization/roleAssignments",
            ))
            .and(query_param("$filter", "principalId eq group-id"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/management/subscriptions/sub-123/providers/Microsoft.Authorization/roleDefinitions/role-1",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "/subscriptions/sub-123/providers/Microsoft.Authorization/roleDefinitions/role-1",
                "properties": {
                    "roleName": "Contributor",
                    "permissions": [{
                        "actions": ["*"],
                        "dataActions": [],
                        "notActions": ["Microsoft.Authorization/roleAssignments/write"],
                        "notDataActions": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete"]
                    }]
                }
            })))
            .mount(&server)
            .await;

        let credential = json!({
            "tenant_id": tenant_id,
            "client_id": client_id,
            "client_secret": "client-secret-value",
            "client_secret_id": key_id,
            "authority_host": server.uri(),
            "graph_base_url": graph_base_url,
            "management_base_url": management_base_url
        });
        let result = map_access_from_json_before(&credential.to_string(), None, Timestamp::now())
            .await
            .unwrap();

        assert_eq!(result.identity.id, "Kingfisher Enterprise App");
        assert_eq!(result.identity.tenant.as_deref(), Some(tenant_id));
        assert_eq!(result.identity.project.as_deref(), Some("sub-123"));
        assert_eq!(
            result.token_details.as_ref().unwrap().last_used_at.as_deref(),
            Some("2024-05-02T02:02:03Z")
        );
        assert_eq!(
            result.provider_metadata.as_ref().unwrap().credential_last_used_source.as_deref(),
            Some(CREDENTIAL_ACTIVITY_SOURCE)
        );
        assert!(
            result
                .permissions
                .privilege_escalation
                .contains(&"Directory.ReadWrite.All".to_string())
        );
        assert!(
            result.permissions.risky.iter().any(|permission| permission.contains("Contributor"))
        );
        assert!(
            result
                .resources
                .iter()
                .any(|resource| resource.resource_type == "azure_resource_group")
        );
        assert!(result.resources.iter().any(|resource| resource.resource_type == "entra_group"));
        assert!(result.roles.iter().any(|role| role.name == "Contributor"));
        let evidence =
            result.provider_metadata.as_ref().unwrap().authorization_evidence.as_ref().unwrap();
        let assignment =
            evidence.policies.iter().find(|policy| policy.kind == "azure_rbac_assignment").unwrap();
        assert_eq!(assignment.scope.as_deref(), Some("/subscriptions/sub-123"));
        assert!(
            assignment.statements[0]
                .not_actions
                .contains(&"Microsoft.Authorization/roleAssignments/write".into())
        );
        assert!(
            assignment.statements[0].not_actions.iter().any(|action| action.starts_with("data:"))
        );
        assert_eq!(assignment.statements[0].condition_keys, vec!["azure_rbac_condition"]);
        assert_eq!(
            result
                .risk_notes
                .iter()
                .filter(|note| note.contains("assignment conditions are present"))
                .count(),
            1
        );
        assert_eq!(
            evidence
                .limitations
                .iter()
                .filter(|note| note.contains("assignment conditions are present"))
                .count(),
            1
        );
        assert!(!serde_json::to_string(&result).unwrap().contains("private-condition-value"));
        assert!(matches!(result.severity, Severity::Critical));
    }
}
