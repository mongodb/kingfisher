use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use kingfisher_scanner::validation::{
    limits::timeout,
    postgres::{PostgresClient, connect_client_with_policy, parse_postgres_url},
};
use tracing::{debug, warn};

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, PermissionSummary, ResourceExposure, RoleBinding, Severity,
    build_recommendations,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);
const ENUMERATION_BUDGET: Duration = Duration::from_secs(30);
const MAX_DATABASES: usize = 100;
const MAX_TABLES: usize = 250;

/// Entry point when invoked via `kingfisher access-map postgres <CREDENTIAL>`.
pub(super) async fn map_access_with_policy(
    args: &AccessMapArgs,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "Postgres URI",
        "Postgres access-map requires a credential file containing the connection URI",
    )?;
    let uri = raw.trim().to_string();
    map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips).await
}

/// Map access for a Postgres connection URI with explicit TLS and SSRF policy.
pub(super) async fn map_access_from_uri_with_policy(
    pg_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let mut client = connect(pg_url, lax_tls, allow_internal_ips).await?;

    let mut risk_notes: Vec<String> = Vec::new();

    // ── 1. Identity ──────────────────────────────────────────────────────────
    let current_user = query_scalar(&mut client, "SELECT current_user").await?;
    let server_version =
        query_scalar(&mut client, "SELECT version()").await.unwrap_or_else(|_| "unknown".into());

    // PostgreSQL documents role attributes in pg_roles and effective memberships in
    // pg_auth_members:
    // https://www.postgresql.org/docs/current/view-pg-roles.html
    // https://www.postgresql.org/docs/current/catalog-pg-auth-members.html
    // Database/table checks below use the documented effective-privilege inquiry functions:
    // https://www.postgresql.org/docs/current/functions-info.html

    // ── 2. Role attributes ───────────────────────────────────────────────────
    let role_attrs = query_role_attributes(&mut client, &current_user).await.unwrap_or_else(|e| {
        warn!("Postgres access-map: failed to query role attributes: {e}");
        risk_notes.push(format!("Role attribute enumeration failed: {e}"));
        RoleAttributes::default()
    });

    // ── 3. Role memberships ──────────────────────────────────────────────────
    let memberships =
        query_role_memberships(&mut client, &current_user).await.unwrap_or_else(|e| {
            warn!("Postgres access-map: failed to query role memberships: {e}");
            risk_notes.push(format!("Role membership enumeration failed: {e}"));
            Vec::new()
        });

    // ── 4. Database privileges ───────────────────────────────────────────────
    let db_privs = query_database_privileges(&mut client, &current_user, &mut risk_notes)
        .await
        .unwrap_or_else(|e| {
            warn!("Postgres access-map: failed to query database privileges: {e}");
            risk_notes.push(format!("Database privilege enumeration failed: {e}"));
            Vec::new()
        });

    // ── 5. Table privileges (in current database) ────────────────────────────
    let table_privs = query_table_privileges(&mut client, &current_user, &mut risk_notes)
        .await
        .unwrap_or_else(|e| {
            warn!("Postgres access-map: failed to query table privileges: {e}");
            risk_notes.push(format!("Table privilege enumeration failed: {e}"));
            Vec::new()
        });

    client.close().await;

    // ── Build roles ──────────────────────────────────────────────────────────
    let mut roles = Vec::new();
    let role_perms: Vec<String> = role_attrs.to_permission_list();

    roles.push(RoleBinding {
        name: current_user.clone(),
        source: "pg_roles".into(),
        permissions: role_perms.clone(),
    });

    for membership in &memberships {
        roles.push(RoleBinding {
            name: membership.clone(),
            source: "role_membership".into(),
            permissions: Vec::new(),
        });
    }

    // ── Build permissions ────────────────────────────────────────────────────
    let mut permissions = PermissionSummary::default();

    // Admin-level attributes
    if role_attrs.superuser {
        permissions.admin.push("SUPERUSER".into());
    }
    if role_attrs.bypass_rls {
        permissions.admin.push("BYPASSRLS".into());
    }

    // Privilege escalation
    if role_attrs.create_role {
        permissions.privilege_escalation.push("CREATEROLE".into());
    }
    if role_attrs.create_db {
        permissions.privilege_escalation.push("CREATEDB".into());
    }
    if role_attrs.replication {
        permissions.privilege_escalation.push("REPLICATION".into());
    }

    // Classify table privileges
    for tp in &table_privs {
        let label =
            format!("{}.{}.{}: {}", tp.database, tp.schema, tp.table, tp.privileges.join(", "));
        let has_write = tp.privileges.iter().any(|p| {
            matches!(
                p.to_uppercase().as_str(),
                "INSERT" | "UPDATE" | "DELETE" | "TRUNCATE" | "TRIGGER"
            )
        });
        if has_write {
            permissions.risky.push(label);
        } else {
            permissions.read_only.push(label);
        }
    }

    // ── Build resources ──────────────────────────────────────────────────────
    let mut resources: Vec<ResourceExposure> = Vec::new();

    for db in &db_privs {
        let priv_list: Vec<String> = db.privileges.clone();
        let has_create = priv_list.iter().any(|p| p.to_uppercase() == "CREATE");
        let risk = if has_create { "medium" } else { "low" };
        resources.push(ResourceExposure {
            resource_type: "database".into(),
            name: db.name.clone(),
            permissions: priv_list,
            risk: risk.into(),
            reason: format!("Database accessible by user '{}'", current_user),
        });
    }

    for tp in &table_privs {
        let has_write = tp.privileges.iter().any(|p| {
            matches!(
                p.to_uppercase().as_str(),
                "INSERT" | "UPDATE" | "DELETE" | "TRUNCATE" | "TRIGGER"
            )
        });
        let risk = if has_write { "medium" } else { "low" };
        resources.push(ResourceExposure {
            resource_type: "table".into(),
            name: format!("{}.{}.{}", tp.database, tp.schema, tp.table),
            permissions: tp.privileges.clone(),
            risk: risk.into(),
            reason: "Table privilege reported by information_schema.role_table_grants".into(),
        });
    }

    // ── Severity ─────────────────────────────────────────────────────────────
    let severity = derive_severity(&role_attrs, &permissions);

    // ── Risk notes ───────────────────────────────────────────────────────────
    if role_attrs.superuser {
        risk_notes.push("User has SUPERUSER privilege — full administrative access".into());
    }
    if role_attrs.bypass_rls {
        risk_notes.push("User can bypass Row-Level Security policies".into());
    }
    if role_attrs.create_role {
        risk_notes.push("User can create new roles — potential privilege escalation vector".into());
    }

    let identity = AccessSummary {
        id: current_user.clone(),
        access_type: if role_attrs.superuser { "superuser" } else { "user" }.into(),
        project: None,
        tenant: None,
        account_id: None,
    };

    Ok(AccessMapResult {
        cloud: "postgres".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: None,
        provider_metadata: Some(super::ProviderMetadata {
            version: Some(server_version),
            ..super::ProviderMetadata::default()
        }),
        fingerprint: None,
    })
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct RoleAttributes {
    superuser: bool,
    create_role: bool,
    create_db: bool,
    login: bool,
    replication: bool,
    bypass_rls: bool,
    inherit: bool,
}

impl RoleAttributes {
    fn to_permission_list(&self) -> Vec<String> {
        let mut perms = Vec::new();
        if self.superuser {
            perms.push("SUPERUSER".into());
        }
        if self.create_role {
            perms.push("CREATEROLE".into());
        }
        if self.create_db {
            perms.push("CREATEDB".into());
        }
        if self.login {
            perms.push("LOGIN".into());
        }
        if self.replication {
            perms.push("REPLICATION".into());
        }
        if self.bypass_rls {
            perms.push("BYPASSRLS".into());
        }
        if self.inherit {
            perms.push("INHERIT".into());
        }
        perms
    }
}

#[derive(Debug)]
struct DatabasePrivilege {
    name: String,
    #[expect(dead_code)]
    owner: String,
    privileges: Vec<String>,
}

#[derive(Debug)]
struct TablePrivilege {
    database: String,
    schema: String,
    table: String,
    privileges: Vec<String>,
}

async fn connect(pg_url: &str, lax_tls: bool, allow_internal_ips: bool) -> Result<PostgresClient> {
    let cfg = parse_postgres_url(pg_url)?;
    timeout(CONNECT_TIMEOUT, connect_client_with_policy(cfg, lax_tls, allow_internal_ips))
        .await
        .map_err(|_| anyhow!("Postgres connection timed out after {CONNECT_TIMEOUT:?}"))?
        .map_err(|e| anyhow!("Postgres connection failed: {e}"))
}

async fn pg_query_one(
    client: &mut PostgresClient,
    query: &str,
    params: &[&str],
) -> Result<Vec<Option<String>>> {
    timeout(QUERY_TIMEOUT, client.query_one(query, params))
        .await
        .map_err(|_| anyhow!("Postgres query timed out after {QUERY_TIMEOUT:?}"))?
}

async fn pg_query(
    client: &mut PostgresClient,
    query: &str,
    params: &[&str],
) -> Result<Vec<Vec<Option<String>>>> {
    timeout(QUERY_TIMEOUT, client.query(query, params))
        .await
        .map_err(|_| anyhow!("Postgres query timed out after {QUERY_TIMEOUT:?}"))?
}

fn col_str(row: &[Option<String>], idx: usize) -> String {
    row.get(idx).and_then(|v| v.clone()).unwrap_or_default()
}

fn col_bool(row: &[Option<String>], idx: usize) -> bool {
    row.get(idx).and_then(|v| v.as_deref()) == Some("t")
}

async fn query_scalar(client: &mut PostgresClient, query: &str) -> Result<String> {
    let row = pg_query_one(client, query, &[]).await.context("query_scalar failed")?;
    Ok(col_str(&row, 0))
}

async fn query_role_attributes(
    client: &mut PostgresClient,
    username: &str,
) -> Result<RoleAttributes> {
    let row = pg_query_one(
        client,
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolinherit \
         FROM pg_roles WHERE rolname = $1",
        &[username],
    )
    .await
    .context("Failed to query pg_roles")?;

    Ok(RoleAttributes {
        superuser: col_bool(&row, 0),
        create_role: col_bool(&row, 1),
        create_db: col_bool(&row, 2),
        login: col_bool(&row, 3),
        replication: col_bool(&row, 4),
        bypass_rls: col_bool(&row, 5),
        inherit: col_bool(&row, 6),
    })
}

async fn query_role_memberships(
    client: &mut PostgresClient,
    username: &str,
) -> Result<Vec<String>> {
    let rows = pg_query(
        client,
        "SELECT r.rolname FROM pg_roles r \
         JOIN pg_auth_members m ON r.oid = m.roleid \
         JOIN pg_roles u ON u.oid = m.member \
         WHERE u.rolname = $1 \
         LIMIT 500",
        &[username],
    )
    .await
    .context("Failed to query role memberships")?;

    Ok(rows.iter().map(|r| col_str(r, 0)).collect())
}

async fn query_database_privileges(
    client: &mut PostgresClient,
    username: &str,
    risk_notes: &mut Vec<String>,
) -> Result<Vec<DatabasePrivilege>> {
    let limit = (MAX_DATABASES + 1).to_string();
    let rows = pg_query(
        client,
        &format!(
            "SELECT d.datname, pg_catalog.pg_get_userbyid(d.datdba) as owner \
             FROM pg_database d \
             WHERE d.datallowconn = true \
             ORDER BY d.datname \
             LIMIT {limit}"
        ),
        &[],
    )
    .await
    .context("Failed to query pg_database")?;

    if rows.len() > MAX_DATABASES {
        risk_notes.push(format!(
            "Database privilege enumeration capped at {MAX_DATABASES} databases; results are partial"
        ));
    }

    let deadline = Instant::now() + ENUMERATION_BUDGET;
    let mut results = Vec::new();
    for row in rows.iter().take(MAX_DATABASES) {
        if Instant::now() >= deadline {
            risk_notes.push(
                "Database privilege enumeration stopped after time budget; results are partial"
                    .into(),
            );
            break;
        }
        let db_name = col_str(row, 0);
        let owner = col_str(row, 1);

        let mut privs = Vec::new();
        match pg_query_one(
            client,
            "SELECT has_database_privilege($1, $2, 'CONNECT'), \
                    has_database_privilege($1, $2, 'CREATE'), \
                    has_database_privilege($1, $2, 'TEMP')",
            &[username, &db_name],
        )
        .await
        {
            Ok(r) => {
                for (idx, priv_name) in ["CONNECT", "CREATE", "TEMP"].iter().enumerate() {
                    if col_bool(&r, idx) {
                        privs.push((*priv_name).to_string());
                    }
                }
            }
            Err(e) => {
                debug!("Postgres access-map: privilege check failed on {db_name}: {e}");
            }
        }

        if !privs.is_empty() {
            results.push(DatabasePrivilege { name: db_name, owner, privileges: privs });
        }
    }

    Ok(results)
}

async fn query_table_privileges(
    client: &mut PostgresClient,
    username: &str,
    risk_notes: &mut Vec<String>,
) -> Result<Vec<TablePrivilege>> {
    let current_db = query_scalar(client, "SELECT current_database()").await?;

    // Enumerate ordinary user tables (bounded), then ask PostgreSQL's effective-privilege function
    // for the complete table permission set in a single query per table.
    let limit = (MAX_TABLES + 1).to_string();
    let rows = pg_query(
        client,
        &format!(
            "SELECT schemaname, tablename \
             FROM pg_catalog.pg_tables \
             WHERE schemaname NOT IN ('pg_catalog', 'information_schema') \
             ORDER BY schemaname, tablename \
             LIMIT {limit}"
        ),
        &[],
    )
    .await
    .context("Failed to query pg_tables")?;

    if rows.len() > MAX_TABLES {
        risk_notes.push(format!(
            "Table privilege enumeration capped at {MAX_TABLES} tables; results are partial"
        ));
    }

    let deadline = Instant::now() + ENUMERATION_BUDGET;
    let mut results = Vec::new();
    const TABLE_PRIVS: [&str; 7] =
        ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"];
    for row in rows.iter().take(MAX_TABLES) {
        if Instant::now() >= deadline {
            risk_notes.push(
                "Table privilege enumeration stopped after time budget; results are partial".into(),
            );
            break;
        }
        let schema = col_str(row, 0);
        let table = col_str(row, 1);
        let qualified = quote_qualified_identifier(&schema, &table);
        let has_row = pg_query_one(
            client,
            "SELECT has_table_privilege($1, $2, 'SELECT'), \
                    has_table_privilege($1, $2, 'INSERT'), \
                    has_table_privilege($1, $2, 'UPDATE'), \
                    has_table_privilege($1, $2, 'DELETE'), \
                    has_table_privilege($1, $2, 'TRUNCATE'), \
                    has_table_privilege($1, $2, 'REFERENCES'), \
                    has_table_privilege($1, $2, 'TRIGGER')",
            &[username, &qualified],
        )
        .await
        .with_context(|| format!("Failed to check privileges on {qualified}"))?;
        let mut privileges = Vec::new();
        for (idx, privilege) in TABLE_PRIVS.iter().enumerate() {
            if col_bool(&has_row, idx) {
                privileges.push((*privilege).to_string());
            }
        }

        if !privileges.is_empty() {
            results.push(TablePrivilege {
                database: current_db.clone(),
                schema,
                table,
                privileges,
            });
        }
    }

    Ok(results)
}

fn quote_qualified_identifier(schema: &str, table: &str) -> String {
    format!("\"{}\".\"{}\"", schema.replace('"', "\"\""), table.replace('"', "\"\""))
}

fn derive_severity(attrs: &RoleAttributes, permissions: &PermissionSummary) -> Severity {
    if attrs.superuser || !permissions.admin.is_empty() {
        Severity::Critical
    } else if attrs.create_role || attrs.replication || !permissions.privilege_escalation.is_empty()
    {
        Severity::High
    } else if !permissions.risky.is_empty() {
        Severity::Medium
    } else {
        Severity::Low
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_attributes_map_to_postgres_role_keywords() {
        let attributes = RoleAttributes {
            superuser: true,
            create_role: true,
            create_db: false,
            login: true,
            replication: false,
            bypass_rls: false,
            inherit: true,
        };
        assert_eq!(
            attributes.to_permission_list(),
            vec!["SUPERUSER", "CREATEROLE", "LOGIN", "INHERIT"]
        );
    }

    #[test]
    fn qualified_identifiers_escape_embedded_quotes() {
        assert_eq!(
            quote_qualified_identifier("tenant", "odd\"table"),
            "\"tenant\".\"odd\"\"table\""
        );
    }
}
