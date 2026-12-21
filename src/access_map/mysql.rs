use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use kingfisher_scanner::validation::{
    limits::timeout,
    mysql::{MysqlClient, parse_mysql_url},
};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, PermissionSummary, ResourceExposure, RoleBinding, Severity,
    build_recommendations,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);

// ─── Grant classification ───────────────────────────────────────────────────

const ADMIN_GRANTS: &[&str] = &["ALL PRIVILEGES", "SUPER", "GRANT OPTION", "CREATE USER"];
const RISKY_GRANTS: &[&str] = &["INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE"];
const READ_GRANTS: &[&str] = &["SELECT", "SHOW DATABASES", "SHOW VIEW"];

// ─── Public entry points ────────────────────────────────────────────────────

/// Entry point when invoked via `kingfisher access-map mysql <CREDENTIAL>`.
pub(super) async fn map_access_with_policy(
    args: &AccessMapArgs,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "MySQL URI",
        "MySQL access-map requires a credential file containing the connection URI",
    )?;
    let uri = raw.trim().to_string();
    map_access_from_uri_with_policy(&uri, lax_tls, allow_internal_ips).await
}

/// Map access for a MySQL connection URI with explicit TLS and SSRF policy.
pub(super) async fn map_access_from_uri_with_policy(
    uri: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let opts = parse_mysql_url(uri).map_err(|e| anyhow!("Failed to parse MySQL URI: {e}"))?;

    let mut conn = timeout(
        CONNECT_TIMEOUT,
        MysqlClient::connect_with_policy(&opts, lax_tls, allow_internal_ips),
    )
    .await
    .map_err(|_| anyhow!("MySQL connection timed out after {CONNECT_TIMEOUT:?}"))?
    .context("MySQL connection failed")?;

    let mut risk_notes: Vec<String> = Vec::new();

    // ── 1. Identity ─────────────────────────────────────────────────────────
    let current_user: String = query_first_col(&mut conn, "SELECT CURRENT_USER()")
        .await
        .context("Failed to query CURRENT_USER()")?
        .unwrap_or_else(|| "unknown".to_string());

    // ── 2. Server version ───────────────────────────────────────────────────
    let server_version: String = query_first_col(&mut conn, "SELECT VERSION()")
        .await
        .unwrap_or(Some("unknown".to_string()))
        .unwrap_or_else(|| "unknown".to_string());

    // ── 3. Grants ───────────────────────────────────────────────────────────
    let grant_rows: Vec<String> =
        query_single_col(&mut conn, "SHOW GRANTS FOR CURRENT_USER()").await.unwrap_or_else(|e| {
            warn!("MySQL access-map: failed to query grants: {e}");
            risk_notes.push(format!("Grant enumeration failed: {e}"));
            Vec::new()
        });

    // ── 4. Databases (resources) ────────────────────────────────────────────
    let databases: Vec<String> =
        query_single_col(&mut conn, "SHOW DATABASES").await.unwrap_or_else(|e| {
            warn!("MySQL access-map: failed to list databases: {e}");
            risk_notes.push(format!("Database enumeration failed: {e}"));
            Vec::new()
        });

    // Done with the connection — disconnect cleanly.
    conn.disconnect().await.ok();

    // ── Parse grants ────────────────────────────────────────────────────────
    let parsed_grants = parse_grants(&grant_rows);

    // ── Build permissions ───────────────────────────────────────────────────
    let mut permissions = PermissionSummary::default();

    for grant in &parsed_grants {
        for priv_name in &grant.privileges {
            let upper = priv_name.to_uppercase();
            if ADMIN_GRANTS.contains(&upper.as_str()) {
                if !permissions.admin.contains(&upper) {
                    permissions.admin.push(upper);
                }
            } else if RISKY_GRANTS.contains(&upper.as_str()) {
                let label = format!("{} ON {}", upper, grant.scope);
                permissions.risky.push(label);
            } else if READ_GRANTS.contains(&upper.as_str()) {
                let label = format!("{} ON {}", upper, grant.scope);
                permissions.read_only.push(label);
            }
        }
    }

    permissions.risky.sort();
    permissions.risky.dedup();
    permissions.read_only.sort();
    permissions.read_only.dedup();

    // ── Build roles ─────────────────────────────────────────────────────────
    let mut roles = Vec::new();
    for grant in &parsed_grants {
        roles.push(RoleBinding {
            name: format!("grant:{}", grant.scope),
            source: "SHOW GRANTS".into(),
            permissions: grant.privileges.clone(),
        });
    }

    // ── Build resources ─────────────────────────────────────────────────────
    let has_global_write = parsed_grants.iter().any(|g| {
        g.scope == "*.*"
            && g.privileges.iter().any(|p| {
                let u = p.to_uppercase();
                ADMIN_GRANTS.contains(&u.as_str()) || RISKY_GRANTS.contains(&u.as_str())
            })
    });

    let mut resources: Vec<ResourceExposure> = Vec::new();
    for db in &databases {
        let db_specific_write = parsed_grants.iter().any(|g| {
            (g.scope == "*.*" || g.scope == format!("`{db}`.*"))
                && g.privileges.iter().any(|p| {
                    let u = p.to_uppercase();
                    ADMIN_GRANTS.contains(&u.as_str()) || RISKY_GRANTS.contains(&u.as_str())
                })
        });
        let risk = if db_specific_write { "medium" } else { "low" };
        resources.push(ResourceExposure {
            resource_type: "database".into(),
            name: db.clone(),
            permissions: parsed_grants
                .iter()
                .filter(|g| g.scope == "*.*" || g.scope == format!("`{db}`.*"))
                .flat_map(|g| g.privileges.clone())
                .collect(),
            risk: risk.into(),
            reason: format!("Database accessible by user '{current_user}'"),
        });
    }

    // ── Severity ────────────────────────────────────────────────────────────
    let has_all_on_global = parsed_grants.iter().any(|g| {
        g.scope == "*.*" && g.privileges.iter().any(|p| p.to_uppercase() == "ALL PRIVILEGES")
    });
    let has_write_on_global = has_global_write;
    let has_write_on_specific = parsed_grants.iter().any(|g| {
        g.scope != "*.*"
            && g.privileges.iter().any(|p| {
                let u = p.to_uppercase();
                RISKY_GRANTS.contains(&u.as_str())
            })
    });

    let severity = if has_all_on_global {
        Severity::Critical
    } else if has_write_on_global {
        Severity::High
    } else if has_write_on_specific {
        Severity::Medium
    } else {
        Severity::Low
    };

    // ── Risk notes ──────────────────────────────────────────────────────────
    if has_all_on_global {
        risk_notes.push(
            "User has ALL PRIVILEGES on *.* — full administrative access to all databases".into(),
        );
    }
    if !permissions.admin.is_empty() && !has_all_on_global {
        risk_notes.push(format!("User has admin-level grants: {}", permissions.admin.join(", ")));
    }

    let identity = AccessSummary {
        id: current_user.clone(),
        access_type: if has_all_on_global { "superuser" } else { "user" }.into(),
        project: None,
        tenant: None,
        account_id: None,
    };

    Ok(AccessMapResult {
        cloud: "mysql".into(),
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

async fn query_first_col(conn: &mut MysqlClient, sql: &str) -> Result<Option<String>> {
    let rows = timeout(QUERY_TIMEOUT, conn.query_rows(sql))
        .await
        .map_err(|_| anyhow!("MySQL query timed out after {QUERY_TIMEOUT:?}"))??;
    Ok(rows.into_iter().next().and_then(|mut r| r.drain(..).next().flatten()))
}

async fn query_single_col(conn: &mut MysqlClient, sql: &str) -> Result<Vec<String>> {
    let rows = timeout(QUERY_TIMEOUT, conn.query_rows(sql))
        .await
        .map_err(|_| anyhow!("MySQL query timed out after {QUERY_TIMEOUT:?}"))??;
    Ok(rows.into_iter().filter_map(|mut r| r.drain(..).next().flatten()).collect())
}

// ─── Grant parsing ──────────────────────────────────────────────────────────

#[derive(Debug)]
struct ParsedGrant {
    privileges: Vec<String>,
    scope: String,
}

/// Parse `SHOW GRANTS` output lines into structured grant entries.
///
/// Example line: `GRANT SELECT, INSERT ON `mydb`.* TO 'user'@'host'`
fn parse_grants(grant_rows: &[String]) -> Vec<ParsedGrant> {
    let mut results = Vec::new();

    for row in grant_rows {
        // ASCII case-folding preserves exact UTF-8 byte offsets for slicing `row`.
        let upper = row.to_ascii_uppercase();
        // Skip proxy grants or other non-standard lines
        if !upper.starts_with("GRANT ") {
            continue;
        }

        // Split at " ON " to separate privileges from scope
        let on_idx = match upper.find(" ON ") {
            Some(idx) => idx,
            None => continue,
        };

        let priv_part = &row[6..on_idx]; // skip "GRANT "
        let after_on = &row[on_idx + 4..]; // skip " ON "

        // Scope is everything up to the next " TO "
        let to_upper = after_on.to_ascii_uppercase();
        let scope = match to_upper.find(" TO ") {
            Some(idx) => after_on[..idx].trim().to_string(),
            None => after_on.trim().to_string(),
        };

        let privileges: Vec<String> = priv_part
            .split(',')
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();

        if !privileges.is_empty() {
            results.push(ParsedGrant { privileges, scope });
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_grants_handles_unicode_byte_length_changes_without_panicking() {
        // `ß` uppercases to `SS` (2->2 bytes) while `İ` lowercases/uppercases across
        // byte boundaries; `ı`/`ſ` also change byte length under Unicode `.to_uppercase()`.
        let rows = vec![
            "GRANT SELECT ON `große_ſ_db`.* TO 'user'@'%'".to_string(),
            "GRANT ALL PRIVILEGES ON `straße`.`tbl` TO 'admin'@'localhost'".to_string(),
        ];
        let parsed = parse_grants(&rows);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].privileges, vec!["SELECT"]);
        assert_eq!(parsed[0].scope, "`große_ſ_db`.*");
        assert_eq!(parsed[1].privileges, vec!["ALL PRIVILEGES"]);
        assert_eq!(parsed[1].scope, "`straße`.`tbl`");
    }
}
