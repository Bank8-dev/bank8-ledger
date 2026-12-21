// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! End-of-day balance history (LEDG-1).
//!
//! `balances` holds only the current position, so any question of the form
//! "what was the balance on the 3rd?" - a customer statement, an interest
//! calculation, an audit sample - cannot be answered from it. This module
//! writes the missing history.
//!
//! # Design
//!
//! * **The close writes, the posting path does not.** Snapshotting on every
//!   posting would put a second table write on the money path for no benefit.
//!   The close runs once per business date and copies the whole position.
//! * **Idempotent per date.** `ON CONFLICT (account, denom, address, phase,
//!   business_date) DO NOTHING` means a re-run of a close converges instead of
//!   duplicating, so an operator can safely retry a failed close.
//! * **Immutable.** RLS grants SELECT and INSERT only, with explicit
//!   `USING (false)` UPDATE/DELETE policies, so a closed date cannot be
//!   rewritten - a statement a customer already received must stay true.
//! * **The business date is the bank's day.** `business_dates` holds one row
//!   per environment: the date the bank is booked to. Every posting, balance
//!   snapshot, hold expiry window and the credit engine's certificate is
//!   stamped with it, so moving the cursor moves the bank's calendar without
//!   touching the wall clock. Without this cursor "end of day" has no meaning.
//! * **A backdated posting is refused.** A posting whose value timestamp
//!   names a day before the business date cannot be booked into a closed day,
//!   so the posting engine rejects it (422) before any row is written.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::NaiveDate;
use serde::Deserialize;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::handlers::{emit_event, err_db, set_tenant_context, AppState};

/// One account's position as it stood at a business date.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct BalanceSnapshotResponse {
    pub account_id: Uuid,
    pub denomination: String,
    pub address: String,
    pub phase: String,
    pub business_date: NaiveDate,
    /// Money is a string on the wire so no client parses it into a float.
    pub amount: String,
}

/// The result of an end-of-day close.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct EodCloseResponse {
    /// The business date that was closed.
    pub business_date: NaiveDate,
    /// The date the bank is now booked to.
    pub next_business_date: NaiveDate,
    /// How many position rows were snapshotted.
    pub snapshots_written: u64,
    /// Rows that already existed for this date (a re-run).
    pub already_snapshotted: u64,
    /// True when this call advanced the cursor; false when it was a replay.
    pub advanced: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CloseBusinessDateRequest {
    /// Close this date. Defaults to the current business date.
    #[serde(default)]
    pub business_date: Option<NaiveDate>,
    /// Optional processing group whose close this is.
    #[serde(default)]
    pub processing_group_id: Option<Uuid>,
    /// Advance the business date cursor. Defaults to true; set false to take a
    /// snapshot without moving the bank's bookkeeping date (useful for a
    /// re-run or a what-if close).
    #[serde(default = "default_true")]
    pub advance: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BalanceHistoryQuery {
    /// Return snapshots for this business date only.
    #[serde(default)]
    pub business_date: Option<NaiveDate>,
    /// Inclusive lower bound on the business date.
    #[serde(default)]
    pub from: Option<NaiveDate>,
    /// Inclusive upper bound on the business date.
    #[serde(default)]
    pub to: Option<NaiveDate>,
    /// Cap the number of rows returned. Defaults to 500, max 5000.
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, serde::Serialize, ToSchema)]
pub struct BusinessDateResponse {
    pub business_date: NaiveDate,
    /// The bank's current instant: the wall clock shifted by the same offset
    /// the business date carries, so a staleness window or an expiry measured
    /// in days follows the bank's calendar.
    pub bank_now: chrono::DateTime<chrono::Utc>,
    pub advanced_by: Option<Uuid>,
    pub advanced_at: Option<chrono::DateTime<chrono::Utc>>,
    /// True while a close has established the cursor; false when the bank
    /// has never closed and is therefore booked to today.
    pub established: bool,
}

/// `GET /v1/business-date` - the day the bank is currently booked to.
///
/// A bank that has never closed is booked to today, so the effective day is
/// always answered; `established` says whether a close set it.
#[utoipa::path(
    get,
    path = "/v1/business-date",
    responses(
        (status = 200, description = "Current business date", body = BusinessDateResponse),
        (status = 403, description = "Missing bank8:ledger:accounts:read scope"),
    ),
    security(("bank8:ledger:accounts:read" = [])),
    tag = "ledger",
)]
pub async fn get_business_date(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<BusinessDateResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:accounts:read"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        r#"SELECT business_date, advanced_by, advanced_at, ledger.bank_now($1) AS bank_now
             FROM business_dates WHERE env_id = $1"#,
    )
    .bind(env_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    let (business_date, bank_now, advanced_by, advanced_at, established) = match row {
        Some(row) => (
            row.get("business_date"),
            row.get("bank_now"),
            row.get("advanced_by"),
            row.get("advanced_at"),
            true,
        ),
        // A bank that has never closed is booked to today.
        None => {
            let today = sqlx::query_scalar::<_, NaiveDate>("SELECT CURRENT_DATE")
                .fetch_one(&mut *conn)
                .await
                .map_err(err_db)?;
            (today, chrono::Utc::now(), None, None, false)
        }
    };
    conn.commit().await.map_err(err_db)?;
    Ok(Json(BusinessDateResponse {
        business_date,
        bank_now,
        advanced_by,
        advanced_at,
        established,
    }))
}

/// `POST /v1/eod/close` - snapshot every position and advance the business date.
///
/// Idempotent: closing the same date twice writes no new snapshots. The cursor
/// only advances when this call is the one that closed the current date, so a
/// replay can never skip a day.
#[utoipa::path(
    post,
    path = "/v1/eod/close",
    request_body = CloseBusinessDateRequest,
    responses(
        (status = 200, description = "Close result", body = EodCloseResponse),
        (status = 403, description = "Missing bank8:ledger:schedules:write scope"),
        (status = 409, description = "The requested date is not the current business date"),
    ),
    security(("bank8:ledger:schedules:write" = [])),
    tag = "ledger",
)]
pub async fn close_business_date(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CloseBusinessDateRequest>,
) -> Result<Json<EodCloseResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:write"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    // Establish the cursor on first use: a bank that has never closed is
    // booked to today.
    let current = sqlx::query_scalar::<_, NaiveDate>(
        r#"INSERT INTO business_dates (env_id, business_date)
           VALUES ($1, CURRENT_DATE)
           ON CONFLICT (env_id) DO UPDATE SET env_id = EXCLUDED.env_id
           RETURNING business_date"#,
    )
    .bind(env_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    let closing = req.business_date.unwrap_or(current);
    if closing != current {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "cannot close {closing}: the business date is {current}. \
                 Closes must run in order so no day is skipped."
            ),
        ));
    }

    // Snapshot the live position. `ON CONFLICT DO NOTHING` makes a re-run
    // converge, so `snapshots_written` reports new rows only.
    let inserted = sqlx::query(
        r#"INSERT INTO balance_snapshots
             (env_id, account_id, denomination, address, phase, business_date,
              amount, processing_group_id)
           SELECT b.env_id, b.account_id, b.denomination, b.address, b.phase,
                  $2, b.amount, $3
             FROM balances b
            WHERE b.env_id = $1
           ON CONFLICT (account_id, denomination, address, phase, business_date)
           DO NOTHING"#,
    )
    .bind(env_id)
    .bind(closing)
    .bind(req.processing_group_id)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    let snapshots_written = inserted.rows_affected();

    // How many positions already had a snapshot for this date.
    let total_positions =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM balances WHERE env_id = $1")
            .bind(env_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(err_db)?;
    let already = (total_positions as u64).saturating_sub(snapshots_written);

    // Advance only if the cursor still sits on the date we just closed. The
    // guard makes concurrent closes safe: the loser sees 0 rows and reports a
    // replay rather than skipping a day.
    let next = closing.succ_opt().unwrap_or(closing);
    let advanced = if req.advance {
        let moved = sqlx::query(
            r#"UPDATE business_dates
                  SET business_date = $2, advanced_by = $3, advanced_at = now(),
                      updated_at = now()
                WHERE env_id = $1 AND business_date = $4"#,
        )
        .bind(env_id)
        .bind(next)
        .bind(req.processing_group_id)
        .bind(closing)
        .execute(&mut *conn)
        .await
        .map_err(err_db)?
        .rows_affected();
        moved > 0
    } else {
        false
    };

    conn.commit().await.map_err(err_db)?;

    emit_event(
        &state.pool,
        env_id,
        "bank8:ledger:eod:closed",
        serde_json::json!({
            "business_date": closing,
            "next_business_date": if advanced { next } else { closing },
            "snapshots_written": snapshots_written,
            "advanced": advanced,
        }),
    )
    .await;

    Ok(Json(EodCloseResponse {
        business_date: closing,
        next_business_date: if advanced { next } else { closing },
        snapshots_written,
        already_snapshotted: already,
        advanced,
    }))
}

/// `GET /v1/accounts/{id}/balances/history` - an account's position over time.
///
/// This is the query that makes statements and audits possible: the current
/// balance answers "now", only the snapshots answer "then".
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/balances/history",
    params(
        ("id" = Uuid, Path, description = "Account ID"),
        ("business_date" = Option<NaiveDate>, Query, description = "Exact date"),
        ("from" = Option<NaiveDate>, Query, description = "Inclusive lower bound"),
        ("to" = Option<NaiveDate>, Query, description = "Inclusive upper bound"),
        ("limit" = Option<i64>, Query, description = "Max rows (default 500, max 5000)"),
    ),
    responses(
        (status = 200, description = "Balance history", body = [BalanceSnapshotResponse]),
        (status = 403, description = "Missing bank8:ledger:accounts:read scope"),
    ),
    security(("bank8:ledger:accounts:read" = [])),
    tag = "ledger",
)]
pub async fn account_balance_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(account_id): Path<Uuid>,
    Query(q): Query<BalanceHistoryQuery>,
) -> Result<Json<Vec<BalanceSnapshotResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:accounts:read"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    // Clamp the limit so a caller cannot pull the entire history by accident.
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);

    let rows = sqlx::query(
        r#"SELECT account_id, denomination, address, phase, business_date, amount
             FROM balance_snapshots
            WHERE env_id = $1
              AND account_id = $2
              AND ($3::date IS NULL OR business_date = $3)
              AND ($4::date IS NULL OR business_date >= $4)
              AND ($5::date IS NULL OR business_date <= $5)
            ORDER BY business_date DESC, denomination, address, phase
            LIMIT $6"#,
    )
    .bind(env_id)
    .bind(account_id)
    .bind(q.business_date)
    .bind(q.from)
    .bind(q.to)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    use rust_decimal::Decimal;
    Ok(Json(
        rows.iter()
            .map(|r| BalanceSnapshotResponse {
                account_id: r.get("account_id"),
                denomination: r.get("denomination"),
                address: r.get("address"),
                phase: r.get("phase"),
                business_date: r.get("business_date"),
                amount: r.get::<Decimal, _>("amount").to_string(),
            })
            .collect(),
    ))
}
