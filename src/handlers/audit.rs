// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Audit handlers - audit events and action logs.

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth;
use crate::handlers::{err_db, set_tenant_context, AppState};

#[derive(Debug, serde::Serialize, ToSchema)]
pub struct AuditEventResponse {
    pub id: uuid::Uuid,
    pub actor_user_id: Option<String>,
    pub action: String,
    pub target_resource_type: Option<String>,
    pub target_resource_id: Option<String>,
    pub correlation_id: Option<String>,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ListAuditQuery {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target_resource_type: Option<String>,
}

/// `GET /v1/audit` - query audit events.
#[utoipa::path(
    get,
    path = "/v1/admin/audit",
    params(
        ("action" = Option<String>, Query, description = "Filter by action"),
        ("target_resource_type" = Option<String>, Query, description = "Filter by target resource type"),
    ),
    responses(
        (status = 200, description = "Audit events", body = [AuditEventResponse]),
        (status = 403, description = "Missing bank8:ledger:audit:read scope"),
    ),
    security(("bank8:ledger:audit:read" = [])),
    tag = "ledger",
)]
pub async fn list_audit_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListAuditQuery>,
) -> Result<Json<Vec<AuditEventResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:audit:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        r#"SELECT id, actor_user_id, action, target_resource_type, target_resource_id, correlation_id, timestamp
             FROM audit_events
            WHERE ($1::text IS NULL OR action = $1)
              AND ($2::text IS NULL OR target_resource_type = $2)
            ORDER BY timestamp DESC LIMIT 200"#,
    )
    .bind(q.action.as_deref()).bind(q.target_resource_type.as_deref())
    .fetch_all(&mut *conn).await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| AuditEventResponse {
                id: r.get("id"),
                actor_user_id: r.get("actor_user_id"),
                action: r.get("action"),
                target_resource_type: r.get("target_resource_type"),
                target_resource_id: r.get("target_resource_id"),
                correlation_id: r.get("correlation_id"),
                timestamp: r.get("timestamp"),
            })
            .collect(),
    ))
}

// ── Action logs  ──────────────────────────────────────────────────

/// `GET /v1/audit/action-logs` - action-filtered audit view (business Audit
/// API `action_logs`).
#[utoipa::path(
    get,
    path = "/v1/audit/action-logs",
    params(("action" = Option<String>, Query, description = "Filter by action")),
    responses(
        (status = 200, description = "Action logs", body = [AuditEventResponse]),
        (status = 403, description = "Missing bank8:ledger:audit:read scope"),
    ),
    security(("bank8:ledger:audit:read" = [])),
    tag = "ledger",
)]
pub async fn list_action_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ActionLogQuery>,
) -> Result<Json<Vec<AuditEventResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:audit:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        r#"SELECT id, actor_user_id, action, target_resource_type, target_resource_id, correlation_id, timestamp
             FROM audit_events
            WHERE env_id = $1 AND ($2::text IS NULL OR action = $2)
            ORDER BY timestamp DESC LIMIT 200"#,
    )
    .bind(a.env_id()).bind(q.action.as_deref())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| AuditEventResponse {
                id: r.get("id"),
                actor_user_id: r.get("actor_user_id"),
                action: r.get("action"),
                target_resource_type: r.get("target_resource_type"),
                target_resource_id: r.get("target_resource_id"),
                correlation_id: r.get("correlation_id"),
                timestamp: r.get("timestamp"),
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ActionLogQuery {
    #[serde(default)]
    pub action: Option<String>,
}

// ── Equity distribution inspection ─────────────────────────────────────────
//
// A READ-ONLY operator view of declared equity distributions and their
// lines. It exists so a distribution can be investigated through the
// service's own API: the tables otherwise have no read route, and a
// question such as "which line carries a negative weight" can only be
// answered by looking at them. It changes nothing.

/// One line of a distribution, as it was recorded when the distribution
/// was computed.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct EquityDistributionLineResponse {
    pub id: uuid::Uuid,
    pub distribution_id: uuid::Uuid,
    pub holder_account_id: uuid::Uuid,
    pub units: rust_decimal::Decimal,
    /// Units multiplied by the days held inside the period. The justification
    /// for the amount, recorded at the time.
    pub share_days: rust_decimal::Decimal,
    pub gross: rust_decimal::Decimal,
    pub tax_withheld: rust_decimal::Decimal,
    pub net: rust_decimal::Decimal,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// A declared distribution with the lines it was split into.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct EquityDistributionResponse {
    pub id: uuid::Uuid,
    pub denomination: String,
    pub class: String,
    pub period: String,
    pub rate_per_unit: rust_decimal::Decimal,
    pub gross_amount: rust_decimal::Decimal,
    pub tax_withheld: rust_decimal::Decimal,
    pub net_paid: rust_decimal::Decimal,
    pub status: String,
    pub declared_on: chrono::NaiveDate,
    pub total_share_days: rust_decimal::Decimal,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub lines: Vec<EquityDistributionLineResponse>,
}

/// `GET /v1/admin/equity-distributions` - list declared equity
/// distributions and their lines, for inspection. Read-only.
#[utoipa::path(
    get,
    path = "/v1/admin/equity-distributions",
    responses(
        (status = 200, description = "Distributions with their lines", body = [EquityDistributionResponse]),
        (status = 403, description = "Missing bank8:ledger:audit:read scope"),
    ),
    security(("bank8:ledger:audit:read" = [])),
    tag = "ledger",
)]
pub async fn list_equity_distributions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:audit:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    // The book is the one the REQUEST names, not the caller's own: an
    // operator inspects a customer environment from the staff environment.
    let env_id = crate::handlers::resolve_org_env(&headers, uuid::Uuid::nil(), a.env_id());
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    let distributions = sqlx::query(
        r#"SELECT id, denomination, class, period, rate_per_unit, gross_amount,
                  tax_withheld, net_paid, status, declared_on, total_share_days, created_at
             FROM equity_distributions
            WHERE env_id = $1
            ORDER BY declared_on DESC, created_at DESC
            LIMIT 200"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    // Every line in the environment, whether or not its distribution still
    // exists: a line whose parent is missing would otherwise be invisible
    // here while still being a row the schema has to hold.
    let lines = sqlx::query(
        r#"SELECT l.id, l.distribution_id, l.holder_account_id, l.units, l.share_days,
                  l.gross, l.tax_withheld, l.net, l.created_at,
                  (d.id IS NOT NULL) AS has_distribution
             FROM equity_distribution_lines l
             LEFT JOIN equity_distributions d ON d.id = l.distribution_id
            WHERE l.env_id = $1
            ORDER BY l.distribution_id, l.holder_account_id"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    // The list is built from distributions. Lines whose distribution is
    // missing cannot sit inside it, so they are counted and returned
    // alongside it: an orphaned line is a data fault the schema has to
    // hold, and hiding it here would make the table look clean.
    let orphaned: Vec<EquityDistributionLineResponse> = lines
        .iter()
        .filter(|l| !l.get::<bool, _>("has_distribution"))
        .map(|l| EquityDistributionLineResponse {
            id: l.get("id"),
            distribution_id: l.get("distribution_id"),
            holder_account_id: l.get("holder_account_id"),
            units: l.get("units"),
            share_days: l.get("share_days"),
            gross: l.get("gross"),
            tax_withheld: l.get("tax_withheld"),
            net: l.get("net"),
            created_at: l.get("created_at"),
        })
        .collect();

    Ok(Json(serde_json::json!({
        "distributions": distributions
            .iter()
            .map(|d| EquityDistributionResponse {
                id: d.get("id"),
                denomination: d.get("denomination"),
                class: d.get("class"),
                period: d.get("period"),
                rate_per_unit: d.get("rate_per_unit"),
                gross_amount: d.get("gross_amount"),
                tax_withheld: d.get("tax_withheld"),
                net_paid: d.get("net_paid"),
                status: d.get("status"),
                declared_on: d.get("declared_on"),
                total_share_days: d.get("total_share_days"),
                created_at: d.get("created_at"),
                lines: lines
                    .iter()
                    .filter(|l| l.get::<bool, _>("has_distribution")
                        && l.get::<uuid::Uuid, _>("distribution_id") == d.get::<uuid::Uuid, _>("id"))
                    .map(|l| EquityDistributionLineResponse {
                        id: l.get("id"),
                        distribution_id: l.get("distribution_id"),
                        holder_account_id: l.get("holder_account_id"),
                        units: l.get("units"),
                        share_days: l.get("share_days"),
                        gross: l.get("gross"),
                        tax_withheld: l.get("tax_withheld"),
                        net: l.get("net"),
                        created_at: l.get("created_at"),
                    })
                    .collect(),
            })
            .collect::<Vec<_>>(),
        "line_count": lines.len(),
        "orphaned_line_count": orphaned.len(),
        "orphaned_lines": orphaned,
    })))
}
