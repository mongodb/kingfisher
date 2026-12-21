use std::time::Duration;

use anyhow::{Context, Result};
use kingfisher_scanner::validation::{
    bson_lite::BsonDoc,
    mongodb::{MongoClient, MongoConnectOptions},
};
use tracing::{debug, warn};

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, PermissionSummary, ProviderMetadata, ResourceExposure,
    RoleBinding, Severity, build_recommendations,
};

const CONNECT_TIMEOUT_MS: u64 = 5_000;
const SELECT_TIMEOUT_MS: u64 = 5_000;

/// Entry point when invoked via `kingfisher access-map mongodb <CREDENTIAL>`.
pub(super) async fn map_access_with_policy(
    args: &AccessMapArgs,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "MongoDB URI",
        "MongoDB access-map requires a credential file containing the connection URI",
    )?;
    let uri = raw.trim().to_string();
    map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips).await
}

/// Map access for a MongoDB connection URI with explicit TLS and SSRF policy.
pub(super) async fn map_access_from_uri_with_policy(
    uri: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let mut client = connect(uri, lax_tls, allow_internal_ips).await?;

    let mut risk_notes: Vec<String> = Vec::new();

    // ── 1. Connection status & identity ──────────────────────────────────────
    let mut conn_cmd = BsonDoc::new();
    conn_cmd.insert("connectionStatus", 1i32);
    conn_cmd.insert("showPrivileges", true);
    let conn_status =
        run_admin_command(&mut client, conn_cmd).await.context("Failed to get connectionStatus")?;

    let (username, auth_db, auth_roles, auth_privileges) = parse_connection_status(&conn_status);

    // ── 2. Server info (read-only) ───────────────────────────────────────────
    let mut build_info_cmd = BsonDoc::new();
    build_info_cmd.insert("buildInfo", 1i32);
    let server_version = match run_admin_command(&mut client, build_info_cmd).await {
        Ok(doc) => doc.get_str("version").unwrap_or("unknown").to_string(),
        Err(e) => {
            debug!("MongoDB access-map: buildInfo failed: {e}");
            "unknown".into()
        }
    };

    // ── 3. List databases (read-only) ────────────────────────────────────────
    let mut read_pref = BsonDoc::new();
    read_pref.insert("mode", "secondaryPreferred");
    let mut list_dbs_cmd = BsonDoc::new();
    list_dbs_cmd.insert("listDatabases", 1i32);
    list_dbs_cmd.insert("nameOnly", false);
    list_dbs_cmd.insert("$readPreference", read_pref);
    let databases = match run_admin_command(&mut client, list_dbs_cmd).await {
        Ok(doc) => parse_database_list(&doc),
        Err(e) => {
            warn!("MongoDB access-map: listDatabases failed: {e}");
            risk_notes.push(format!("Database enumeration failed: {e}"));
            Vec::new()
        }
    };

    // ── 4. For each database, list collections (read-only) ───────────────────
    let mut collection_resources = Vec::new();
    for db_info in &databases {
        match list_collections(&mut client, &db_info.name).await {
            Ok(colls) => {
                for coll in colls {
                    collection_resources.push(CollectionInfo {
                        database: db_info.name.clone(),
                        name: coll.name,
                        collection_type: coll.collection_type,
                        size_bytes: coll.size_bytes,
                    });
                }
            }
            Err(e) => {
                debug!("MongoDB access-map: listCollections on {} failed: {}", db_info.name, e);
            }
        }
    }

    // ── Build roles ──────────────────────────────────────────────────────────
    let mut roles: Vec<RoleBinding> = Vec::new();
    for role in &auth_roles {
        let role_permissions: Vec<String> = auth_privileges
            .iter()
            .filter(|p| {
                // Include privileges from this role's database or cluster-wide
                p.resource_db.as_deref() == Some(&role.db) || p.resource_db.as_deref() == Some("")
            })
            .flat_map(|p| p.actions.clone())
            .collect();

        roles.push(RoleBinding {
            name: format!("{}.{}", role.db, role.role),
            source: "connectionStatus".into(),
            permissions: role_permissions,
        });
    }

    if roles.is_empty() && !username.is_empty() {
        roles.push(RoleBinding {
            name: username.clone(),
            source: "connectionStatus".into(),
            permissions: Vec::new(),
        });
    }

    // ── Build permissions ────────────────────────────────────────────────────
    let mut permissions = PermissionSummary::default();
    let all_actions: Vec<String> = auth_privileges.iter().flat_map(|p| p.actions.clone()).collect();

    for action in &all_actions {
        let a = action.to_lowercase();
        if is_admin_action(&a) {
            permissions.admin.push(action.clone());
        } else if is_privilege_escalation_action(&a) {
            permissions.privilege_escalation.push(action.clone());
        } else if is_read_only_action(&a) {
            permissions.read_only.push(action.clone());
        } else if is_risky_action(&a) {
            permissions.risky.push(action.clone());
        } else {
            // Default: classify unknown as risky
            permissions.risky.push(action.clone());
        }
    }

    // Deduplicate
    permissions.sort_and_dedup();

    // ── Build resources ──────────────────────────────────────────────────────
    let mut resources: Vec<ResourceExposure> = Vec::new();

    for db_info in &databases {
        let db_actions: Vec<String> = auth_privileges
            .iter()
            .filter(|p| {
                p.resource_db.as_deref() == Some(&db_info.name)
                    || p.resource_db.as_deref() == Some("")
            })
            .flat_map(|p| p.actions.clone())
            .collect();

        let has_write = db_actions.iter().any(|a| is_write_action(a));
        let risk = if has_write { "medium" } else { "low" };

        resources.push(ResourceExposure {
            resource_type: "database".into(),
            name: db_info.name.clone(),
            permissions: db_actions,
            risk: risk.into(),
            reason: if let Some(size) = db_info.size_on_disk {
                format!("Database (size: {size} bytes)")
            } else {
                "Database accessible by user".into()
            },
        });
    }

    for coll in &collection_resources {
        let collection_actions =
            effective_collection_actions(&auth_privileges, &coll.database, &coll.name);
        let has_write = collection_actions.iter().any(|action| is_write_action(action));
        let risk = if has_write { "medium" } else { "low" };

        resources.push(ResourceExposure {
            resource_type: "collection".into(),
            name: format!("{}.{}", coll.database, coll.name),
            permissions: collection_actions,
            risk: risk.into(),
            reason: if let Some(size) = coll.size_bytes {
                format!("{} collection (size: {size} bytes)", coll.collection_type)
            } else {
                format!("{} collection", coll.collection_type)
            },
        });
    }

    // ── Severity ─────────────────────────────────────────────────────────────
    let severity = derive_severity(&permissions);

    // ── Risk notes ───────────────────────────────────────────────────────────
    if !permissions.admin.is_empty() {
        risk_notes.push("User has administrative privileges on this MongoDB deployment".into());
    }
    if auth_privileges.iter().any(|p| {
        p.resource_db.as_deref() == Some("") && p.resource_collection.as_deref() == Some("")
    }) {
        risk_notes.push("User has cluster-wide privileges".into());
    }

    let identity = AccessSummary {
        id: if username.is_empty() { "anonymous".into() } else { username.clone() },
        access_type: if !permissions.admin.is_empty() {
            "admin_user".into()
        } else {
            "user".into()
        },
        project: Some(auth_db.clone()).filter(|s| !s.is_empty()),
        tenant: None,
        account_id: None,
    };

    Ok(AccessMapResult {
        cloud: "mongodb".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: None,
        provider_metadata: Some(ProviderMetadata {
            version: Some(server_version),
            ..ProviderMetadata::default()
        }),
        fingerprint: None,
    })
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

async fn connect(uri: &str, lax_tls: bool, allow_internal_ips: bool) -> Result<MongoClient> {
    MongoClient::connect(
        uri,
        MongoConnectOptions {
            force_lax_tls: lax_tls,
            connect_timeout: Some(Duration::from_millis(CONNECT_TIMEOUT_MS)),
            io_timeout: Some(Duration::from_millis(SELECT_TIMEOUT_MS)),
            srv_timeout: Some(Duration::from_millis(CONNECT_TIMEOUT_MS)),
            allow_internal_ips,
        },
    )
    .await
    .context("Failed to connect to MongoDB")
}

async fn run_admin_command(client: &mut MongoClient, command: BsonDoc) -> Result<BsonDoc> {
    client.run_command("admin", command).await.context("MongoDB admin command failed")
}

#[derive(Debug, Default)]
struct MongoRole {
    role: String,
    db: String,
}

#[derive(Debug, Default)]
struct MongoPrivilege {
    resource_db: Option<String>,
    resource_collection: Option<String>,
    actions: Vec<String>,
}

#[derive(Debug)]
struct DatabaseInfo {
    name: String,
    size_on_disk: Option<i64>,
}

#[derive(Debug)]
struct CollectionInfo {
    database: String,
    name: String,
    collection_type: String,
    size_bytes: Option<i64>,
}

struct RawCollectionInfo {
    name: String,
    collection_type: String,
    size_bytes: Option<i64>,
}

fn parse_connection_status(doc: &BsonDoc) -> (String, String, Vec<MongoRole>, Vec<MongoPrivilege>) {
    let auth_info = doc.get_document("authInfo").ok();

    let users = auth_info
        .and_then(|ai| ai.get_array("authenticatedUsers").ok())
        .map(|a| a.to_vec())
        .unwrap_or_default();

    let (username, auth_db) = users
        .first()
        .and_then(|u| {
            let doc = u.as_document()?;
            let user = doc.get_str("user").ok()?.to_string();
            let db = doc.get_str("db").ok()?.to_string();
            Some((user, db))
        })
        .unwrap_or_default();

    let roles_arr = auth_info
        .and_then(|ai| ai.get_array("authenticatedUserRoles").ok())
        .map(|a| a.to_vec())
        .unwrap_or_default();

    let roles: Vec<MongoRole> = roles_arr
        .iter()
        .filter_map(|r| {
            let doc = r.as_document()?;
            Some(MongoRole {
                role: doc.get_str("role").ok()?.to_string(),
                db: doc.get_str("db").ok()?.to_string(),
            })
        })
        .collect();

    let privs_arr = auth_info
        .and_then(|ai| ai.get_array("authenticatedUserPrivileges").ok())
        .map(|a| a.to_vec())
        .unwrap_or_default();

    let privileges: Vec<MongoPrivilege> = privs_arr
        .iter()
        .filter_map(|p| {
            let doc = p.as_document()?;
            let resource = doc.get_document("resource").ok()?;
            let actions = doc
                .get_array("actions")
                .ok()?
                .iter()
                .filter_map(|a| a.as_str().map(|s| s.to_string()))
                .collect();

            Some(MongoPrivilege {
                resource_db: resource.get_str("db").ok().map(|s| s.to_string()),
                resource_collection: resource.get_str("collection").ok().map(|s| s.to_string()),
                actions,
            })
        })
        .collect();

    (username, auth_db, roles, privileges)
}

fn effective_collection_actions(
    privileges: &[MongoPrivilege],
    database: &str,
    collection: &str,
) -> Vec<String> {
    let mut actions: Vec<String> = privileges
        .iter()
        .filter(|privilege| {
            matches!(privilege.resource_db.as_deref(), Some(""))
                || privilege.resource_db.as_deref() == Some(database)
        })
        .filter(|privilege| {
            matches!(privilege.resource_collection.as_deref(), None | Some(""))
                || privilege.resource_collection.as_deref() == Some(collection)
        })
        .flat_map(|privilege| privilege.actions.iter().cloned())
        .collect();
    actions.sort();
    actions.dedup();
    actions
}

fn parse_database_list(doc: &BsonDoc) -> Vec<DatabaseInfo> {
    let dbs = match doc.get_array("databases") {
        Ok(arr) => arr,
        Err(_) => return Vec::new(),
    };

    dbs.iter()
        .filter_map(|d| {
            let doc = d.as_document()?;
            let name = doc.get_str("name").ok()?.to_string();
            let size_on_disk = doc
                .get_i64("sizeOnDisk")
                .ok()
                .or_else(|| doc.get_f64("sizeOnDisk").ok().map(|f| f as i64));
            Some(DatabaseInfo { name, size_on_disk })
        })
        .collect()
}

async fn list_collections(
    client: &mut MongoClient,
    db_name: &str,
) -> Result<Vec<RawCollectionInfo>> {
    let mut read_pref = BsonDoc::new();
    read_pref.insert("mode", "secondaryPreferred");
    let mut cmd = BsonDoc::new();
    cmd.insert("listCollections", 1i32);
    cmd.insert("nameOnly", false);
    cmd.insert("$readPreference", read_pref);
    let result = client.run_command(db_name, cmd).await.context("listCollections failed")?;

    let cursor = match result.get_document("cursor") {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };

    let first_batch = match cursor.get_array("firstBatch") {
        Ok(arr) => arr,
        Err(_) => return Ok(Vec::new()),
    };

    let mut collections = Vec::new();
    for item in first_batch {
        if let Some(doc) = item.as_document() {
            let name = doc.get_str("name").unwrap_or("unknown").to_string();
            let coll_type = doc.get_str("type").unwrap_or("collection").to_string();

            // Try to get size from options or info subdocument
            let size_bytes =
                doc.get_document("info").ok().and_then(|info| info.get_i64("size").ok());

            collections.push(RawCollectionInfo { name, collection_type: coll_type, size_bytes });
        }
    }

    Ok(collections)
}

fn is_admin_action(action: &str) -> bool {
    matches!(
        action,
        "shutdown"
            | "replsetstatechange"
            | "resync"
            | "applicationmessage"
            | "closeallsessions"
            | "forceuniverserecovery"
            | "internal"
            | "hostinfo"
    ) || action.contains("adm")
        || action == "root"
}

fn is_privilege_escalation_action(action: &str) -> bool {
    matches!(
        action,
        "createrole"
            | "createuser"
            | "droprole"
            | "dropuser"
            | "grantrole"
            | "revokerole"
            | "grantrolestouser"
            | "revokerolesfrommuser"
            | "updateuser"
    )
}

fn is_read_only_action(action: &str) -> bool {
    matches!(
        action,
        "find"
            | "listdatabases"
            | "listcollections"
            | "listindexes"
            | "collstats"
            | "dbstats"
            | "connpoolstats"
            | "serverstatus"
            | "toploogy"
            | "getcmdlineopts"
            | "getlog"
            | "getparameter"
            | "indexstats"
            | "top"
            | "validate"
            | "dbhash"
    )
}

fn is_risky_action(action: &str) -> bool {
    is_write_action(action)
        || matches!(
            action,
            "bypassdocumentvalidation" | "enablesharding" | "movechunk" | "splitchunk"
        )
}

fn is_write_action(action: &str) -> bool {
    matches!(
        action,
        "insert"
            | "update"
            | "remove"
            | "createcollection"
            | "dropcollection"
            | "dropdatabase"
            | "createindex"
            | "dropindex"
            | "converttorecapped"
            | "renamecollectionsamedatabase"
    )
}

fn derive_severity(permissions: &PermissionSummary) -> Severity {
    if !permissions.admin.is_empty() {
        Severity::Critical
    } else if !permissions.privilege_escalation.is_empty() {
        Severity::High
    } else if !permissions.risky.is_empty() {
        Severity::Medium
    } else {
        Severity::Low
    }
}

#[cfg(test)]
mod tests {
    use super::{MongoPrivilege, effective_collection_actions};

    #[test]
    fn collection_permissions_include_database_and_matching_collection_scopes() {
        let privileges = vec![
            MongoPrivilege {
                resource_db: Some("inventory".into()),
                resource_collection: Some("".into()),
                actions: vec!["find".into(), "insert".into()],
            },
            MongoPrivilege {
                resource_db: Some("inventory".into()),
                resource_collection: Some("orders".into()),
                actions: vec!["update".into()],
            },
            MongoPrivilege {
                resource_db: Some("inventory".into()),
                resource_collection: Some("customers".into()),
                actions: vec!["remove".into()],
            },
            MongoPrivilege {
                resource_db: Some("".into()),
                resource_collection: Some("".into()),
                actions: vec!["find".into(), "listIndexes".into()],
            },
        ];

        assert_eq!(
            effective_collection_actions(&privileges, "inventory", "orders"),
            vec!["find", "insert", "listIndexes", "update"]
        );
    }
}
