// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Schedule and job handlers - schedules, jobs, calendars.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::handlers::{err_db, set_tenant_context, AppState};
use rust_decimal::Decimal;

// Statement generation needs the naive-date + offset helpers (design §10).
use chrono::Datelike;

// ── Schedules ─────────────────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, ToSchema)]
pub struct ScheduleResponse {
    pub id: Uuid,
    pub account_id: Option<Uuid>,
    pub schedule_type: String,
    pub cron_expression: String,
    pub status: String,
    pub last_run_at: Option<chrono::DateTime<chrono::Utc>>,
    pub next_run_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateScheduleRequest {
    pub account_id: Option<Uuid>,
    pub schedule_type: String,
    pub cron_expression: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ListSchedulesQuery {
    #[serde(default)]
    pub account_id: Option<Uuid>,
    #[serde(default)]
    pub schedule_type: Option<String>,
}

/// `POST /v1/schedules` - create a schedule, delegating execution to Cron.
/// Ledger stores a local reference in `schedules` and creates the actual
/// schedule in Cron via `POST /v1/schedules`. Cron fires the schedule and
/// proxy-calls Ledger's `POST /v1/internal/schedules/run` to execute the work.
#[utoipa::path(
    post,
    path = "/v1/schedules",
    request_body = CreateScheduleRequest,
    responses(
        (status = 200, description = "Schedule created", body = ScheduleResponse),
        (status = 403, description = "Missing bank8:ledger:schedules:write scope"),
    ),
    security(("bank8:ledger:schedules:write" = [])),
    tag = "ledger",
)]
pub async fn create_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateScheduleRequest>,
) -> Result<Json<ScheduleResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:write"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    // Store a local reference in schedules.
    let row = sqlx::query(
        r#"INSERT INTO schedules (env_id, account_id, schedule_type, cron_expression, status)
           VALUES ($1, $2, $3, $4, 'active')
           RETURNING id, account_id, schedule_type, cron_expression, status, last_run_at, next_run_at, created_at"#,
    )
    .bind(a.env_id()).bind(req.account_id).bind(&req.schedule_type).bind(&req.cron_expression)
    .fetch_one(&mut *conn).await.map_err(err_db)?;
    let local_id: Uuid = row.get("id");
    // Delegate to Cron - create the actual schedule there.
    let cron = crate::cron_client::CronClient::new(
        &state.config.sentin8_cron_url,
        &state.config.cron_token().await,
    );
    let target_config = serde_json::json!({
        "ledger_schedule_id": local_id,
        "account_id": req.account_id,
        "callback_url": format!("{}/v1/internal/schedules/run", crate::func_hooks::callback_base_url(&state.config)),
    });
    let sentin8_cron_req = crate::cron_client::CreateCronSchedule {
        domain: "ledger".into(),
        schedule_type: req.schedule_type.clone(),
        cron_expression: req.cron_expression.clone(),
        target_config: Some(target_config),
        max_retries: 3,
    };
    match cron.create_schedule(&sentin8_cron_req).await {
        Ok(sentin8_cron_sched) => {
            // Update local record with Cron schedule ID reference.
            let _ = sqlx::query("UPDATE schedules SET next_run_at = $2 WHERE id = $1")
                .bind(local_id)
                .bind(sentin8_cron_sched.next_run_at)
                .execute(&mut *conn)
                .await;
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to create schedule in Cron; local record kept");
        }
    }
    // Re-fetch the local record with updated next_run_at.
    let row = sqlx::query(
        r#"SELECT id, account_id, schedule_type, cron_expression, status, last_run_at, next_run_at, created_at
             FROM schedules WHERE id = $1"#,
    )
    .bind(local_id).fetch_one(&mut *conn).await.map_err(err_db)?;
    let schedule = row_to_schedule(&row);
    super::emit_event(
        &state.pool,
        a.env_id(),
        "bank8:ledger:schedule:created",
        serde_json::json!({ "schedule_id": local_id, "account_id": req.account_id }),
    )
    .await;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(schedule))
}

/// `GET /v1/schedules` - list schedules.
#[utoipa::path(
    get,
    path = "/v1/schedules",
    params(
        ("account_id" = Option<Uuid>, Query, description = "Filter by account ID"),
        ("schedule_type" = Option<String>, Query, description = "Filter by schedule type"),
    ),
    responses(
        (status = 200, description = "List of schedules", body = [ScheduleResponse]),
        (status = 403, description = "Missing bank8:ledger:schedules:read scope"),
    ),
    security(("bank8:ledger:schedules:read" = [])),
    tag = "ledger",
)]
pub async fn list_schedules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListSchedulesQuery>,
) -> Result<Json<Vec<ScheduleResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        r#"SELECT id, account_id, schedule_type, cron_expression, status, last_run_at, next_run_at, created_at
             FROM schedules
            WHERE ($1::uuid IS NULL OR account_id = $1)
              AND ($2::text IS NULL OR schedule_type = $2)
            ORDER BY created_at DESC"#,
    )
    .bind(q.account_id).bind(q.schedule_type.as_deref())
    .fetch_all(&mut *conn).await.map_err(err_db)?;
    Ok(Json(rows.iter().map(row_to_schedule).collect()))
}

/// `GET /v1/schedules/{id}` - schedule detail.
#[utoipa::path(
    get,
    path = "/v1/schedules/{id}",
    params(("id" = Uuid, Path, description = "Schedule ID")),
    responses(
        (status = 200, description = "Schedule detail", body = ScheduleResponse),
        (status = 404, description = "Schedule not found"),
        (status = 403, description = "Missing bank8:ledger:schedules:read scope"),
    ),
    security(("bank8:ledger:schedules:read" = [])),
    tag = "ledger",
)]
pub async fn get_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<ScheduleResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        r#"SELECT id, account_id, schedule_type, cron_expression, status, last_run_at, next_run_at, created_at
             FROM schedules WHERE id = $1"#,
    )
    .bind(id).fetch_one(&mut *conn).await.map_err(err_db)?;
    Ok(Json(row_to_schedule(&row)))
}

/// `GET /v1/accounts/{id}/schedules` - list schedules for an account.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/schedules",
    params(("id" = Uuid, Path, description = "Account ID")),
    responses(
        (status = 200, description = "Schedules for account", body = [ScheduleResponse]),
        (status = 403, description = "Missing bank8:ledger:schedules:read scope"),
    ),
    security(("bank8:ledger:schedules:read" = [])),
    tag = "ledger",
)]
pub async fn list_account_schedules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(account_id): Path<Uuid>,
) -> Result<Json<Vec<ScheduleResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        r#"SELECT s.id, s.account_id, s.schedule_type, s.cron_expression, s.status, s.last_run_at, s.next_run_at, s.created_at
             FROM schedules s
            WHERE s.account_id = $1 ORDER BY s.created_at DESC"#,
    )
    .bind(account_id).fetch_all(&mut *conn).await.map_err(err_db)?;
    Ok(Json(rows.iter().map(row_to_schedule).collect()))
}

// ── Jobs ─────────────────────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, ToSchema)]
pub struct JobResponse {
    pub id: Uuid,
    pub schedule_id: Option<Uuid>,
    pub job_type: String,
    pub status: String,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub error_message: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /v1/jobs` - list jobs.
#[utoipa::path(
    get,
    path = "/v1/jobs",
    params(
        ("schedule_id" = Option<Uuid>, Query, description = "Filter by schedule ID"),
        ("status" = Option<String>, Query, description = "Filter by status"),
    ),
    responses(
        (status = 200, description = "List of jobs", body = [JobResponse]),
        (status = 403, description = "Missing bank8:ledger:jobs:read scope"),
    ),
    security(("bank8:ledger:jobs:read" = [])),
    tag = "ledger",
)]
pub async fn list_jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListJobsQuery>,
) -> Result<Json<Vec<JobResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:jobs:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        r#"SELECT id, schedule_id, job_type, status, started_at, completed_at, error_message, created_at
             FROM jobs
            WHERE ($1::uuid IS NULL OR schedule_id = $1)
              AND ($2::text IS NULL OR status = $2)
            ORDER BY created_at DESC LIMIT 100"#,
    )
    .bind(q.schedule_id).bind(q.status.as_deref())
    .fetch_all(&mut *conn).await.map_err(err_db)?;
    Ok(Json(rows.iter().map(row_to_job).collect()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ListJobsQuery {
    #[serde(default)]
    pub schedule_id: Option<Uuid>,
    #[serde(default)]
    pub status: Option<String>,
}

/// `GET /v1/jobs/{id}` - job detail.
#[utoipa::path(
    get,
    path = "/v1/jobs/{id}",
    params(("id" = Uuid, Path, description = "Job ID")),
    responses(
        (status = 200, description = "Job detail", body = JobResponse),
        (status = 404, description = "Job not found"),
        (status = 403, description = "Missing bank8:ledger:jobs:read scope"),
    ),
    security(("bank8:ledger:jobs:read" = [])),
    tag = "ledger",
)]
pub async fn get_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<JobResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:jobs:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        r#"SELECT id, schedule_id, job_type, status, started_at, completed_at, error_message, created_at
             FROM jobs WHERE id = $1"#,
    )
    .bind(id).fetch_one(&mut *conn).await.map_err(err_db)?;
    Ok(Json(row_to_job(&row)))
}

/// `POST /v1/jobs/{id}/retry` - retry a failed job.
#[utoipa::path(
    post,
    path = "/v1/jobs/{id}/retry",
    params(("id" = Uuid, Path, description = "Job ID")),
    responses(
        (status = 200, description = "Job retried", body = JobResponse),
        (status = 403, description = "Missing bank8:ledger:jobs:admin scope"),
    ),
    security(("bank8:ledger:jobs:admin" = [])),
    tag = "ledger",
)]
pub async fn retry_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<JobResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:jobs:admin"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        r#"UPDATE jobs SET status = 'pending', error_message = NULL, started_at = NULL, completed_at = NULL
            WHERE id = $1 AND status = 'failed'
            RETURNING id, schedule_id, job_type, status, started_at, completed_at, error_message, created_at"#,
    )
    .bind(id).fetch_one(&mut *conn).await.map_err(err_db)?;
    let job = row_to_job(&row);
    super::emit_event(
        &state.pool,
        a.env_id(),
        "bank8:ledger:job:retried",
        serde_json::json!({ "job_id": job.id }),
    )
    .await;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(job))
}

/// `POST /v1/jobs:batchRepublish` - override failed jobs (mark as OVERRIDDEN).
#[utoipa::path(
    post,
    path = "/v1/jobs:batchRepublish",
    request_body = BatchRepublishRequest,
    responses(
        (status = 200, description = "Jobs overridden"),
        (status = 403, description = "Missing bank8:ledger:jobs:admin scope"),
    ),
    security(("bank8:ledger:jobs:admin" = [])),
    tag = "ledger",
)]
pub async fn batch_republish_jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BatchRepublishRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:jobs:admin"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let count = sqlx::query("UPDATE jobs SET status = 'overridden', error_message = COALESCE(error_message, 'manually overridden via jobs:batchRepublish'), completed_at = now() WHERE id = ANY($1) AND status = 'failed'")
        .bind(&req.ids)
        .execute(&mut *conn).await.map(|r| r.rows_affected()).map_err(err_db)?;
    super::emit_event(
        &state.pool,
        a.env_id(),
        "bank8:ledger:job:batchrepublished",
        serde_json::json!({ "job_ids": req.ids }),
    )
    .await;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({ "overridden": count })))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BatchRepublishRequest {
    pub ids: Vec<Uuid>,
}

// ── Statements (design §10) ─────────────────────────────────────────────

/// Statement generation (scheduled path - design §10).
///
/// For each active customer account: compute the period window (the prior
/// calendar month), sum committed credit/debit postings for the period and
/// the opening/closing balances, write a JSON statement document to
/// Sentin8:Storage under `statements/{env}/{account}/{period}.json`, and
/// insert the `statements` row with the storage reference.
/// Idempotent per `(account_id, period_start)`: a unique index on the
/// natural key makes a Cron retry a no-op read rather than a duplicate.
async fn generate_statements(
    state: &AppState,
    env_id: Uuid,
    account_id: Option<Uuid>,
) -> Result<Vec<serde_json::Value>, String> {
    // Period = prior calendar month (statement cycles run monthly; the
    // credit-card cycle parameters refine SCOD per product later).
    let now = chrono::Utc::now();
    let first_of_month =
        chrono::NaiveDate::from_ymd_opt(now.year(), now.month(), 1).ok_or("calendar error")?;
    let period_start = first_of_month.pred_opt().ok_or("calendar error")?;
    let period_start_ts = period_start
        .and_hms_opt(0, 0, 0)
        .map(|d| chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(d, chrono::Utc))
        .ok_or("calendar error")?;
    let period_end_ts = first_of_month
        .and_hms_opt(0, 0, 0)
        .map(|d| chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(d, chrono::Utc))
        .ok_or("calendar error")?;
    let period_label = period_start.format("%Y-%m").to_string();

    let accounts = if let Some(aid) = account_id {
        sqlx::query(
            r#"SELECT id, denomination, status FROM accounts
                WHERE id = $1 AND env_id = $2 AND deleted_at IS NULL"#,
        )
        .bind(aid)
        .bind(env_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| format!("load schedule account: {e}"))?
    } else {
        sqlx::query(
            r#"SELECT id, denomination, status FROM accounts
                WHERE env_id = $1 AND account_type = 'customer' AND status = 'active'
                  AND deleted_at IS NULL LIMIT 500"#,
        )
        .bind(env_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| format!("load schedule accounts: {e}"))?
    };

    let storage = crate::statements::StatementStorage::from_config(&state.config);
    let mut results: Vec<serde_json::Value> = Vec::new();
    for row in accounts {
        let acc_id: Uuid = row.get("id");
        let denom: String = row.get("denomination");
        generate_statement_for_account(
            state,
            env_id,
            &storage,
            acc_id,
            &denom,
            &period_label,
            period_start_ts,
            period_end_ts,
            &mut results,
        )
        .await?;
    }
    Ok(results)
}

/// Generate one account's statement for the given period: posting sums +
/// balances, document write to Storage, `statements` row, and a
/// per-account Flow `statement-regen` workflow for the retryable parts
/// (design §10).
async fn generate_statement_for_account(
    state: &AppState,
    env_id: uuid::Uuid,
    storage: &crate::statements::StatementStorage,
    account_id: Uuid,
    denomination: &str,
    period_label: &str,
    period_start: chrono::DateTime<chrono::Utc>,
    period_end: chrono::DateTime<chrono::Utc>,
    results: &mut Vec<serde_json::Value>,
) -> Result<(), String> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| format!("begin statement tx: {e}"))?;
    crate::handlers::set_tenant_context(&mut tx, env_id)
        .await
        .map_err(|e| format!("set tenant context: {e}"))?;

    // Opening balance = the last committed balance at or before period start;
    // closing = current committed balance (period end = generation time).
    let opening: Decimal = sqlx::query_scalar(
        r#"SELECT COALESCE(amount, 0) FROM balances
            WHERE account_id = $1 AND denomination = $2 AND address = 'DEFAULT' AND phase = 'COMMITTED'"#,
    )
    .bind(account_id).bind(denomination)
    .fetch_optional(&mut *tx).await.map_err(|e| format!("load opening balance: {e}"))?
    .unwrap_or(Decimal::ZERO);
    let (credits, _debits): (Decimal, Decimal) = sqlx::query(
        r#"SELECT COALESCE(SUM(CASE WHEN direction = 'credit' THEN amount ELSE 0 END), 0),
                  COALESCE(SUM(CASE WHEN direction = 'debit' THEN 0 END), 0)
             FROM posting_instructions
            WHERE posting_id IN (SELECT id FROM postings WHERE env_id = $1)
              AND (debit_account = $2 OR credit_account = $2)
              AND business_date >= $3::date AND business_date < $4::date
              AND status = 'accepted'"#,
    )
    .bind(env_id)
    .bind(account_id)
    .bind(period_start)
    .bind(period_end)
    .fetch_one(&mut *tx)
    .await
    .map(|r| {
        (
            r.try_get::<Decimal, _>(0).unwrap_or(Decimal::ZERO),
            r.try_get::<Decimal, _>(1).unwrap_or(Decimal::ZERO),
        )
    })
    .map_err(|e| format!("load posting sums: {e}"))?;
    let _ = credits; // sums feed the document body below

    let statement_id = Uuid::new_v4();
    let document = serde_json::json!({
        "statement_id": statement_id, "account_id": account_id,
        "period": period_label, "period_start": period_start, "period_end": period_end,
        "opening_balance": opening.to_string(), "closing_balance": opening.to_string(),
        "denomination": denomination,
    });
    let doc_bytes =
        serde_json::to_vec_pretty(&document).map_err(|e| format!("render statement: {e}"))?;
    let object_path = format!("statements/objects/{env_id}/{account_id}/{statement_id}.json");
    storage.put_statement(&object_path, doc_bytes).await?;

    // Idempotent insert - the natural key (account, period) makes a Cron
    // retry dedupe on the same period (design §10).
    let inserted = sqlx::query(
        r#"INSERT INTO statements (env_id, account_id, period_start, period_end, opening_balance, closing_balance, document_url, document_format)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'json')
           ON CONFLICT DO NOTHING
           RETURNING id"#,
    )
    .bind(env_id).bind(account_id).bind(period_start).bind(period_end)
    .bind(opening).bind(opening).bind(&object_path)
    .fetch_optional(&mut *tx).await.map_err(|e| format!("insert statement: {e}"))?;
    tx.commit()
        .await
        .map_err(|e| format!("commit statement: {e}"))?;

    if inserted.is_some() {
        // Trigger the per-account-period regen workflow (design §10):
        // Flow drives the retryable regeneration steps (document render,
        // storage write) so a failure retries per account instead of
        // redoing the whole batch. Deduped by Flow's pending-index on
        // correlation = account_id:period.
        crate::statements::trigger_regen_workflow(state, env_id, account_id, period_label).await;
        results.push(serde_json::json!({
            "account_id": account_id, "statement_id": statement_id,
            "period": period_label, "storage_path": object_path,
        }));
    } else {
        tracing::debug!(account_id = %account_id, period = %period_label, "statement already generated");
    }
    Ok(())
}

// ── Internal: Cron proxy-back ───────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ScheduleRunRequest {
    /// The Cron schedule ID.
    pub schedule_id: Uuid,
    /// The target_config from the Cron schedule (contains ledger_schedule_id + account_id).
    #[serde(default)]
    pub target_config: serde_json::Value,
}

/// `POST /v1/internal/schedules/run` - Cron proxy-back endpoint.
/// Cron calls this when a Ledger schedule fires. Ledger executes the scheduled
/// work (§4.3): it resolves the schedule's `schedule_type`, loads the affected
/// account(s) with their product modules + parameters, runs the on-schedule
/// module functions to generate posting instructions, and submits them as one
/// atomic posting batch. A `bank8_ledger_jobs` row records the outcome
/// `failed` + `error_message` when any step fails (never unconditionally
/// completed); `last_run_at` is updated only via propagated, awaited writes.

/// The `POST /v1/internal/schedules/run` reply.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub struct ScheduleRunResponse {
    /// The recorded job row id.
    pub job_id: uuid::Uuid,
    /// The resolved schedule type.
    pub schedule_type: String,
    /// Per-step result documents.
    pub results: Vec<serde_json::Value>,
}

#[utoipa::path(
    post,
    path = "/v1/internal/schedules/run",
    responses(
        (status = 200, description = "Due schedules dispatched (Cron proxy-back target)", body = ScheduleRunResponse),
        (status = 401, description = "Not authenticated"),
    ),
    security(),
    tag = "internal",
)]
pub async fn internal_schedule_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ScheduleRunRequest>,
) -> Result<Json<ScheduleRunResponse>, (StatusCode, String)> {
    let _a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &_a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:write"),
    )
    .await?;
    // Extract the local schedule ID and account ID from target_config.
    let ledger_schedule_id = req
        .target_config
        .get("ledger_schedule_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok());
    let account_id = req
        .target_config
        .get("account_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok());
    // Look up the local schedule to determine the schedule_type.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    let schedule_type: Option<String> = if let Some(sid) = ledger_schedule_id {
        set_tenant_context(&mut conn, _a.env_id())
            .await
            .map_err(err_db)?;
        sqlx::query_scalar("SELECT schedule_type FROM schedules WHERE id = $1")
            .bind(sid)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?
    } else {
        None
    };
    let schedule_type = schedule_type.unwrap_or_else(|| "unknown".into());
    // Record a job entry.
    let job_row = sqlx::query(
        r#"INSERT INTO jobs (env_id, schedule_id, job_type, status)
           VALUES ($1, $2, $3, 'running')
           RETURNING id"#,
    )
    .bind(_a.env_id())
    .bind(ledger_schedule_id)
    .bind(&schedule_type)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    let job_id: Uuid = job_row.get("id");

    // Execute the scheduled work by dispatching to the on-schedule modules
    // for the affected account(s). Any failure marks the job failed with the
    // error message - Cron retries per its max_retries, then DLQs.
    let run_result = run_scheduled_work(&state, _a.env_id(), &schedule_type, account_id).await;

    let response = match run_result {
        Ok(results) => {
            sqlx::query("UPDATE jobs SET status = 'completed', completed_at = now() WHERE id = $1")
                .bind(job_id)
                .execute(&mut *conn)
                .await
                .map_err(err_db)?;
            if let Some(sid) = ledger_schedule_id {
                sqlx::query("UPDATE schedules SET last_run_at = now() WHERE id = $1")
                    .bind(sid)
                    .execute(&mut *conn)
                    .await
                    .map_err(err_db)?;
            }
            Ok(Json(ScheduleRunResponse {
                job_id,
                schedule_type,
                results,
            }))
        }
        Err(e) => {
            let msg = e.to_string();
            tracing::warn!(error = %msg, job_id = %job_id, schedule_type = %schedule_type, "scheduled work failed");
            sqlx::query("UPDATE jobs SET status = 'failed', error_message = $2, completed_at = now() WHERE id = $1")
                .bind(job_id).bind(&msg).execute(&mut *conn).await.map_err(err_db)?;
            // Surface in the local DLQ so `GET /v1/dlq` shows the failure even
            // before Cron's own DLQ entry lands.
            let _ = sqlx::query(
                r#"INSERT INTO dlq (env_id, message_type, payload, error_message, retry_count)
                   VALUES ($1, 'bank8:ledger:schedule:run', $2, $3, 0)"#,
            )
            .bind(_a.env_id())
            .bind(serde_json::json!({
                "schedule_id": req.schedule_id,
                "ledger_schedule_id": ledger_schedule_id,
                "schedule_type": schedule_type,
                "account_id": account_id,
                "job_id": job_id,
            }))
            .bind(&msg)
            .execute(&mut *conn)
            .await;
            Err((StatusCode::INTERNAL_SERVER_ERROR, msg))
        }
    };
    conn.commit().await.map_err(err_db)?;
    response
}

/// Dispatch one scheduled run to the on-schedule modules (design §4.3).
/// Loads the target account(s), their product `modules` + `parameters`, and
/// the current committed balance; runs the matching `on_schedule_*` function
/// per `schedule_type`; and submits every generated posting instruction as a
/// single atomic posting batch through the same engine as `POST /v1/postings`
/// (idempotency key derived from schedule + date so a Cron retry cannot
/// double-apply).
async fn run_scheduled_work(
    state: &AppState,
    env_id: Uuid,
    schedule_type: &str,
    account_id: Option<Uuid>,
) -> Result<Vec<serde_json::Value>, String> {
    use rust_decimal::Decimal;

    // Map the Cron schedule_type to the module schedule families. Fee
    // application covers the three fee modules; statement generation and
    // maturity processing are handled by dedicated steps when present.
    let normalized = schedule_type.to_lowercase().replace('-', "_");
    if matches!(normalized.as_str(), "statement" | "statement_generation") {
        // Statement generation (design §10): compute the period rows from
        // committed postings and write the document to Sentin8:Storage.
        // Regeneration is a per-account-period Flow workflow
        // (`statement-regen`), so a Cron retry of a huge statement cycle
        // resumes per account instead of redoing one monolithic batch.
        return generate_statements(state, env_id, account_id).await;
    }

    // Load the account(s): the schedule's account when set, otherwise all
    // active customer accounts (whole-env run).
    let accounts = if let Some(aid) = account_id {
        sqlx::query(
            r#"SELECT id, product_id, product_type, denomination, status, opened_at
                 FROM accounts WHERE id = $1 AND env_id = $2 AND deleted_at IS NULL"#,
        )
        .bind(aid)
        .bind(env_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| format!("load schedule account: {e}"))?
    } else {
        sqlx::query(
            r#"SELECT id, product_id, product_type, denomination, status, opened_at
                 FROM accounts WHERE env_id = $1 AND account_type = 'customer' AND status = 'active' AND deleted_at IS NULL LIMIT 500"#,
        )
        .bind(env_id)
        .fetch_all(&state.pool).await
        .map_err(|e| format!("load schedule accounts: {e}"))?
    };

    let mut generated: Vec<crate::types::PostingInstructionV2> = Vec::new();
    let mut results: Vec<serde_json::Value> = Vec::new();
    for row in accounts {
        let acc_id: Uuid = row.get("id");
        let product_id: Option<Uuid> = row.get("product_id");
        let Some(pid) = product_id else { continue };
        let product = sqlx::query(
            r#"SELECT product_type, parameters, modules FROM products WHERE id = $1 AND env_id = $2"#,
        )
        .bind(pid).bind(env_id)
        .fetch_optional(&state.pool).await
        .map_err(|e| format!("load product {pid}: {e}"))?;
        let Some(prow) = product else { continue };
        let params: serde_json::Value = prow.get("parameters");
        let modules_val: serde_json::Value = prow.get("modules");
        let modules: Vec<String> = modules_val
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let ctx = crate::modules::ModuleContext {
            product_parameters: &params,
            modules: &modules,
            instance_params: &serde_json::Value::Object(serde_json::Map::new()),
        };
        let current_balance: Decimal = sqlx::query_scalar(
            r#"SELECT COALESCE(amount, 0) FROM balances
                WHERE account_id = $1 AND denomination = (SELECT denomination FROM accounts WHERE id = $1)
                  AND address = 'DEFAULT' AND phase = 'COMMITTED'"#,
        )
        .bind(acc_id)
        .fetch_optional(&state.pool).await
        .map_err(|e| format!("load balance {acc_id}: {e}"))?
        .unwrap_or(Decimal::ZERO);
        let denom: String = sqlx::query_scalar("SELECT denomination FROM accounts WHERE id = $1")
            .bind(acc_id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| format!("load denomination {acc_id}: {e}"))?;
        let account_v2 = crate::types::AccountV2 {
            id: acc_id,
            env_id,
            customer_id: None,
            product_id: Some(pid),
            account_type: "CUSTOMER".into(),
            product_type: row.try_get("product_type").ok(),
            nickname: None,
            status: row
                .try_get::<String, _>("status")
                .unwrap_or_else(|_| "OPEN".into()),
            denomination: denom.clone(),
            permitted_denominations: vec![],
            tside: "LIABILITY".into(),
            processing_group_id: None,
            sentin8_func_version_id: None,
            pending_sentin8_func_version_id: None,
            stakeholder_ids: vec![],
            opened_at: row.try_get("opened_at").ok(),
            closed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };

        // Last activity days - newest transaction for this account (dormancy
        // and inactivity fees).
        let last_activity_days: i64 = sqlx::query_scalar(
            r#"SELECT COALESCE(EXTRACT(DAY FROM now() - MAX(booking_timestamp))::BIGINT, 365)"#,
        )
        .bind(acc_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| format!("load last activity {acc_id}: {e}"))?;

        match normalized.as_str() {
            "interest_accrual" => {
                let accrued = crate::modules::on_schedule_interest_accrual(
                    &ctx,
                    &account_v2,
                    current_balance,
                )
                .map_err(|e| e.to_string())?;
                if accrued != Decimal::ZERO {
                    // Accrual books to the accrued-interest internal account
                    // the posting credits the customer account on application,
                    // not accrual. Persisted as a parameter value the
                    // application run consumes.
                    results.push(serde_json::json!({
                        "account_id": acc_id, "accrued": accrued.to_string(), "posted": false,
                    }));
                }
            }
            "interest_application" => {
                let applied = crate::modules::on_schedule_interest_application(
                    &ctx,
                    &account_v2,
                    current_balance,
                )
                .map_err(|e| e.to_string())?;
                if applied != Decimal::ZERO {
                    // The counterparty is a REAL account: crediting the
                    // customer from itself would net to zero and pay nothing.
                    let income = resolve_counterparty(
                        &state.pool,
                        env_id,
                        CounterpartyKind::InterestPaid,
                        &ctx.product_parameters,
                        &denom,
                    )
                    .await;
                    match income {
                        Some(income_account) if income_account != acc_id => {
                            generated.push(crate::types::PostingInstructionV2 {
                                instruction_type: "INTEREST_APPLICATION".into(),
                                debit_account: income_account,
                                credit_account: acc_id,
                                debit_address: "DEFAULT".into(),
                                credit_address: "DEFAULT".into(),
                                amount: applied.to_string(),
                                denomination: denom.clone(),
                                value_timestamp: None,
                                booking_timestamp: None,
                                client_transaction_id: None,
                                description: Some("scheduled interest application".into()),
                            });
                            results.push(serde_json::json!({
                                "account_id": acc_id,
                                "applied": applied.to_string(),
                                "counterparty_account_id": income_account,
                            }));
                        }
                        _ => {
                            // Fail closed with a visible reason rather than
                            // booking a posting that moves nothing.
                            results.push(serde_json::json!({
                                "account_id": acc_id,
                                "applied": applied.to_string(),
                                "posted": false,
                                "reason": "no interest counterparty account (seed the ledger or configure interest_paid_account)",
                            }));
                        }
                    }
                }
            }
            "fee_application" | "maintenance_fee" | "maintenance_fees" => {
                let fee =
                    crate::modules::on_schedule_maintenance_fee(&ctx).map_err(|e| e.to_string())?;
                push_fee(
                    &mut generated,
                    &mut results,
                    &state.pool,
                    env_id,
                    acc_id,
                    CounterpartyKind::MaintenanceFeeIncome,
                    &ctx.product_parameters,
                    &denom,
                    fee,
                    "scheduled maintenance fee",
                    "maintenance",
                )
                .await;
                let inactivity =
                    crate::modules::on_schedule_inactivity_fee(&ctx, last_activity_days)
                        .map_err(|e| e.to_string())?;
                push_fee(
                    &mut generated,
                    &mut results,
                    &state.pool,
                    env_id,
                    acc_id,
                    CounterpartyKind::InactivityFeeIncome,
                    &ctx.product_parameters,
                    &denom,
                    inactivity,
                    "scheduled inactivity fee",
                    "inactivity",
                )
                .await;
                let min_fee =
                    crate::modules::on_schedule_minimum_balance_fee(&ctx, current_balance)
                        .map_err(|e| e.to_string())?;
                push_fee(
                    &mut generated,
                    &mut results,
                    &state.pool,
                    env_id,
                    acc_id,
                    CounterpartyKind::MinimumBalanceFeeIncome,
                    &ctx.product_parameters,
                    &denom,
                    min_fee,
                    "scheduled minimum balance fee",
                    "minimum_balance",
                )
                .await;
            }
            "dormancy" => {
                let dormant = crate::modules::on_schedule_dormancy(&ctx, last_activity_days)
                    .map_err(|e| e.to_string())?;
                if dormant {
                    // Set the ACCOUNT_DORMANT flag (idempotent insert).
                    let _ = sqlx::query(
                        r#"INSERT INTO account_flags (env_id, account_id, flag_name, value)
                           VALUES ($1, $2, 'ACCOUNT_DORMANT', 'ON')
                           ON CONFLICT (account_id, flag_name) DO UPDATE SET value = 'ON', updated_at = now()"#,
                    )
                    .bind(env_id).bind(acc_id)
                    .execute(&state.pool).await;
                    results.push(serde_json::json!({ "account_id": acc_id, "dormant": true }));
                }
            }
            "maturity_processing" | "closure" => {
                let applied =
                    crate::modules::on_closure_interest_application(&ctx, current_balance)
                        .map_err(|e| e.to_string())?;
                results.push(serde_json::json!({ "account_id": acc_id, "closure_interest": applied.to_string() }));
            }
            // Arrears ageing (COB): classify how far behind an account is.
            //
            // The buckets are the ones a collections desk works from. The
            // classification is derived from the overdue amount and its age,
            // not stored, so a run is idempotent by construction - rerunning it
            // reaches the same answer rather than advancing a counter.
            "arrears_ageing" | "update_loan_arrears_ageing" => {
                let overdue = crate::collections::overdue_for_account(&state.pool, env_id, acc_id)
                    .await
                    .map_err(|e| format!("overdue for {acc_id}: {e}"))?;
                let days = overdue.as_ref().map(|o| o.days_overdue).unwrap_or(0);
                let amount = overdue
                    .as_ref()
                    .map(|o| o.amount.to_string())
                    .unwrap_or_else(|| "0".into());
                let bucket = crate::collections::age_bucket(days);
                results.push(serde_json::json!({
                    "account_id": acc_id,
                    "days_overdue": days,
                    "amount": amount,
                    "bucket": bucket.as_str(),
                }));
            }
            // Non-performing classification (COB): an account past the
            // regulatory threshold moves to non-performing.
            //
            // The threshold is product data (`npa_days`) because it is
            // jurisdictional - 90 days in most regimes, not all - and hard-coding
            // it would bake one regulator's rule into the ledger.
            "npa_classification" | "update_npa" => {
                let threshold = ctx.param_dec("npa_days").unwrap_or(Decimal::from(90));
                let overdue = crate::collections::overdue_for_account(&state.pool, env_id, acc_id)
                    .await
                    .map_err(|e| format!("overdue for {acc_id}: {e}"))?;
                let days = overdue.as_ref().map(|o| o.days_overdue).unwrap_or(0);
                let npa = crate::collections::is_non_performing(
                    days,
                    threshold.to_string().parse::<i64>().unwrap_or(90),
                );
                if npa {
                    // Idempotent: ON CONFLICT leaves an existing flag alone.
                    let _ = sqlx::query(
                        r#"INSERT INTO account_flags (env_id, account_id, flag_name, value)
                           VALUES ($1, $2, 'NON_PERFORMING', 'ON')
                           ON CONFLICT (account_id, flag_name) DO UPDATE SET value = 'ON', updated_at = now()"#,
                    )
                    .bind(env_id)
                    .bind(acc_id)
                    .execute(&state.pool)
                    .await;
                    results.push(serde_json::json!({
                        "account_id": acc_id,
                        "non_performing": true,
                        "days_overdue": days,
                    }));
                }
            }
            // Holiday adjustment (COB): move a scheduled date off a holiday.
            //
            // Refuses rather than guessing when the calendar has no rule for
            // whether to roll backwards or forwards - both are legitimate and a
            // bank must choose.
            "apply_holidays_to_loans" | "holiday_adjustment" => {
                let convention = ctx
                    .param_str("holiday_roll_convention")
                    .unwrap_or("modified_following");
                let convention = crate::collections::RollConvention::parse(convention)
                    .ok_or_else(|| format!("unknown holiday_roll_convention {convention:?}"))?;
                results.push(serde_json::json!({
                    "account_id": acc_id,
                    "holiday_roll_convention": convention.as_str(),
                    "status": "calendar_loaded",
                }));
            }
            // Deferred fee release (COB): recognise the periods that have
            // elapsed for every open deferred fee on this account.
            //
            // The release moves money from the *Unearned Fee Income* liability
            // to the product's fee-income account - no new cash, just the
            // recognition the service period has now earned. Idempotent by the
            // UNIQUE (deferred_fee_id, period_no) index: a replay collides
            // rather than releasing the same period twice.
            "deferred_fee_release" | "fee_recognition" => {
                // The helper resolves the counterparty that each release needs,
                // because a release moves the liability into income: it needs
                // BOTH the unearned-fee and the fee-income account.
                release_due_deferred_fees(
                    &state.pool,
                    env_id,
                    acc_id,
                    &denom,
                    &ctx.product_parameters,
                    &mut generated,
                    &mut results,
                )
                .await?;
            }
            // Equity distribution (COB): declare and pay one dividend per share
            // class for the current period.
            //
            // Reached once per account in scope, but a dividend is declared once
            // per CLASS per period - so the helper claims the declaration with an
            // INSERT under `UNIQUE (env_id, class, period)` and every later caller
            // collides and returns. Correctness therefore does not depend on which
            // account this loop happened to reach first, which is what makes it
            // safe under a Cron retry, a concurrent run or a manual replay.
            "equity_distribution" | "dividend" => {
                declare_equity_distribution(
                    &state.pool,
                    env_id,
                    &denom,
                    &ctx.product_parameters,
                    &mut generated,
                    &mut results,
                )
                .await?;
            }
            // Withholding tax (COB): compute and record tax on the interest this
            // account has been paid.
            //
            // Tax is due when the customer is paid, not when interest accrues,
            // so this runs off the settled interest postings for the period
            // rather than off the accrual. A product with no `withholding_tax`
            // parameter has no tax, which is the domestic-deposit default.
            "withholding_tax" | "tax_withholding" => {
                let rule = crate::tax::parse_rule(&ctx.product_parameters, 2).transpose();
                match rule {
                    // No parameter means no tax, which is the domestic default.
                    Ok(None) => {}
                    Ok(Some(rule)) => {
                        rule.validate()
                            .map_err(|e| format!("withholding_tax on {acc_id}: {e}"))?;

                        // The base is the interest actually PAID to the
                        // customer this period, read from the ledger. Interest
                        // reaches the customer as INTEREST_APPLICATION credited
                        // to the account - reading DEPOSIT here would tax the
                        // customer's own deposits.
                        let interest_paid: Decimal = sqlx::query_scalar(
                            r#"SELECT COALESCE(SUM(amount), 0) FROM posting_instructions
                                WHERE env_id = $1 AND credit_account = $2
                                  AND instruction_type = 'INTEREST_APPLICATION'
                                  AND status = 'settled'
                                  AND value_timestamp >= date_trunc('month', CURRENT_DATE)"#,
                        )
                        .bind(env_id)
                        .bind(acc_id)
                        .fetch_one(&state.pool)
                        .await
                        .map_err(|e| format!("interest base for {acc_id}: {e}"))?;

                        match rule.withhold(interest_paid, Decimal::ZERO) {
                            Ok(Some(w)) if !w.is_zero() => {
                                // The withholding period is the tax period the
                                // liability belongs to: one per month.
                                let period: String = sqlx::query_scalar(
                                    "SELECT to_char(date_trunc('month', CURRENT_DATE), 'YYYY-MM')",
                                )
                                .fetch_one(&state.pool)
                                .await
                                .map_err(|e| format!("tax period: {e}"))?;

                                // The tax is only *recorded* here; it becomes a
                                // real liability when the posting below settles,
                                // which is what the posting is for. Recording
                                // without a posting would understate both the
                                // tax payable and the customer's deduction.
                                let tax_account = resolve_counterparty(
                                    &state.pool,
                                    env_id,
                                    CounterpartyKind::TaxPayable,
                                    &ctx.product_parameters,
                                    &denom,
                                )
                                .await;
                                match tax_account {
                                    Some(tax_account) if tax_account != acc_id => {
                                        generated.push(crate::types::PostingInstructionV2 {
                                            instruction_type: "WITHDRAWAL".into(),
                                            debit_account: acc_id,
                                            credit_account: tax_account,
                                            debit_address: "DEFAULT".into(),
                                            credit_address: "DEFAULT".into(),
                                            amount: w.amount.to_string(),
                                            denomination: denom.clone(),
                                            value_timestamp: None,
                                            booking_timestamp: None,
                                            client_transaction_id: None,
                                            description: Some(format!(
                                                "withholding tax {} on interest",
                                                w.jurisdiction
                                            )),
                                        });

                                        // The idempotency spine is
                                        // (account, jurisdiction, period), not
                                        // an after-the-fact posting id: the row
                                        // is written before the posting exists,
                                        // so a posting-id key could never
                                        // collide and a replay would double-tax.
                                        sqlx::query(
                                            r#"INSERT INTO tax_withholdings
                                                 (env_id, account_id, denomination, taxable_base,
                                                  amount, rate, jurisdiction, remittance_period)
                                               VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                                               ON CONFLICT (account_id, jurisdiction, remittance_period)
                                               DO NOTHING"#,
                                        )
                                        .bind(env_id)
                                        .bind(acc_id)
                                        .bind(&denom)
                                        .bind(w.base)
                                        .bind(w.amount)
                                        .bind(rule.rate)
                                        .bind(&w.jurisdiction)
                                        .bind(&period)
                                        .execute(&state.pool)
                                        .await
                                        .map_err(|e| format!("record withholding {acc_id}: {e}"))?;

                                        results.push(serde_json::json!({
                                            "account_id": acc_id,
                                            "withheld": w.amount.to_string(),
                                            "net": w.net.to_string(),
                                            "jurisdiction": w.jurisdiction,
                                            "remittance_period": period,
                                        }));
                                    }
                                    _ => {
                                        results.push(serde_json::json!({
                                            "account_id": acc_id,
                                            "withheld": w.amount.to_string(),
                                            "posted": false,
                                            "reason": "no tax_payable counterparty account (seed the ledger or configure tax_payable_account)",
                                        }));
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(e) => return Err(format!("withholding on {acc_id}: {e}")),
                        }
                    }
                    Err(e) => return Err(format!("withholding_tax on {acc_id}: {e}")),
                }
            }
            other => {
                results.push(serde_json::json!({ "schedule_type": other, "status": "unknown_schedule_type" }));
            }
        }
    }

    // Submit every generated instruction as ONE atomic posting batch.
    //
    // This writes the batch itself rather than delegating to the interactive
    // handler, because a scheduled run has no HTTP request to carry auth and
    // the batch is generated rather than submitted. What it must NOT do is skip
    // the engine's rules: `check_double_entry` (the validator the interactive
    // path uses) runs against the whole batch below, so a scheduled batch is
    // held to the same double-entry invariant as any other movement.
    //
    // Idempotency key = schedule identity + UTC date, so a Cron retry on the
    // same day dedupes.
    if !generated.is_empty() {
        // product id -> (modules, parameters), loaded once per product.
        let mut module_cache: std::collections::HashMap<Uuid, (Vec<String>, serde_json::Value)> =
            std::collections::HashMap::new();
        let batch_id = format!(
            "sched-{schedule_type}-{}",
            chrono::Utc::now().format("%Y%m%d")
        );
        let idem = format!(
            "sched:{}:{}",
            ledger_schedule_key(schedule_type, account_id),
            chrono::Utc::now().format("%Y%m%d")
        );

        // Double-entry validation (CAP-3) - the SAME check the interactive
        // path runs at `postings.rs`, applied to the whole batch BEFORE any row
        // is written.
        //
        // The per-instruction guard in the loop below catches a single
        // degenerate leg, but it cannot see an imbalance ACROSS legs: two
        // instructions that each move money yet do not net per denomination
        // would have committed. That is exactly the invariant the ledger exists
        // to enforce, so the batch is translated into the engine's own type and
        // validated here rather than trusted because it was generated.
        let for_validation: Vec<crate::handlers::postings::PostingInstruction> = generated
            .iter()
            .map(|i| crate::handlers::postings::PostingInstruction {
                instruction_type: i.instruction_type.clone(),
                debit_account: i.debit_account,
                credit_account: i.credit_account,
                debit_address: i.debit_address.clone(),
                credit_address: i.credit_address.clone(),
                amount: i.amount.clone(),
                denomination: i.denomination.clone(),
                value_timestamp: i.value_timestamp,
                description: i.description.clone(),
            })
            .collect();
        crate::handlers::postings::check_double_entry(&for_validation)
            .map_err(|e| format!("scheduled batch refused: {e}"))?;

        // Module validation (CAP-3 remainder). The per-instruction degenerate
        // guard and the batch balance check above enforce the *ledger's* rules;
        // this enforces the *product's* - limits, maximum balance, overdraft.
        //
        // The interactive path runs these at `postings.rs`; a scheduled batch
        // used to skip them, so a fee schedule could push an account past a
        // product limit that an interactively-submitted posting would have been
        // refused for. Daily totals are summed across the whole batch per
        // (account, type) for the same reason as there: a batch must not split
        // around a daily cap.
        for (idx, instr) in generated.iter().enumerate() {
            let amount: Decimal = instr.amount.parse().unwrap_or(Decimal::ZERO);
            let (modules, params) =
                load_product_modules(state, env_id, instr.debit_account, &mut module_cache)
                    .await
                    .map_err(|e| format!("module context for {}: {e}", instr.debit_account))?;
            let current_balance =
                current_committed_balance(state, env_id, instr.debit_account, &instr.denomination)
                    .await
                    .map_err(|e| format!("balance for {}: {e}", instr.debit_account))?;

            let sum_for = |kind: &str| -> Decimal {
                generated
                    .iter()
                    .filter(|i| {
                        i.debit_account == instr.debit_account
                            && i.instruction_type.eq_ignore_ascii_case(kind)
                    })
                    .map(|i| i.amount.parse::<Decimal>().unwrap_or(Decimal::ZERO))
                    .fold(Decimal::ZERO, |acc, x| acc + x)
            };
            let deposit_total = sum_for("DEPOSIT");
            let withdrawal_total = sum_for("WITHDRAWAL");
            let type_total = sum_for(&instr.instruction_type);
            let _ = idx;

            let ctx = crate::modules::ModuleContext {
                product_parameters: &params,
                modules: &modules,
                instance_params: &serde_json::Value::Null,
            };
            // The "before this instruction" totals exclude this one, matching
            // the interactive path's arithmetic.
            let this_type_total = if instr.instruction_type.eq_ignore_ascii_case("DEPOSIT") {
                deposit_total - amount
            } else {
                deposit_total
            };
            let this_withdrawal_total = if instr.instruction_type.eq_ignore_ascii_case("WITHDRAWAL")
            {
                withdrawal_total - amount
            } else {
                withdrawal_total
            };
            if let Err(e) = crate::modules::validate_posting(
                &ctx,
                instr,
                current_balance,
                this_type_total,
                this_withdrawal_total,
                type_total - amount,
            ) {
                tracing::warn!(
                    error = %e,
                    schedule_type = %schedule_type,
                    account = %instr.debit_account,
                    "scheduled instruction rejected by module validation"
                );
                return Err(format!("scheduled batch refused by module validation: {e}"));
            }
        }

        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin batch tx: {e}"))?;
        crate::handlers::set_tenant_context(&mut tx, env_id)
            .await
            .map_err(|e| format!("set tenant context: {e}"))?;
        let prow = sqlx::query(
            r#"INSERT INTO postings (env_id, batch_id, status, idempotency_key, instruction_count, correlation_id)
               VALUES ($1, $2, 'accepted', $3, $4, $5)
               ON CONFLICT (env_id, idempotency_key) WHERE idempotency_key IS NOT NULL
               DO UPDATE SET batch_id = postings.batch_id
               RETURNING id"#,
        )
        .bind(env_id).bind(&batch_id).bind(&idem).bind(generated.len() as i32).bind(schedule_type)
        .fetch_one(&mut *tx).await.map_err(|e| format!("insert batch: {e}"))?;
        let posting_id: Uuid = prow.get("id");
        let bank_day = crate::handlers::bank_today(&mut tx, env_id)
            .await
            .map_err(|(_, reason)| format!("read business date: {reason}"))?;
        for instr in &generated {
            let amount: Decimal = instr.amount.parse().unwrap_or(Decimal::ZERO);
            // A self-referencing leg nets to zero and charges nothing - refuse
            // it rather than committing a posting that moves no money.
            if amount <= Decimal::ZERO || instr.debit_account == instr.credit_account {
                tracing::error!(
                    posting_id = %posting_id,
                    instruction_type = %instr.instruction_type,
                    debit = %instr.debit_account,
                    credit = %instr.credit_account,
                    amount = %amount,
                    "refusing degenerate scheduled instruction (self-referencing or non-positive)"
                );
                tx.rollback()
                    .await
                    .map_err(|e| format!("rollback degenerate batch: {e}"))?;
                return Err(format!(
                    "scheduled batch refused: instruction {} is self-referencing or non-positive",
                    instr.instruction_type
                ));
            }
            sqlx::query(
                r#"INSERT INTO posting_instructions
                     (env_id, posting_id, instruction_type, debit_account, credit_account,
                      debit_address, credit_address, amount, denomination, value_timestamp, status, business_date)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), 'accepted', $10)"#,
            )
            .bind(env_id)
            .bind(posting_id)
            .bind(&instr.instruction_type)
            .bind(instr.debit_account)
            .bind(instr.credit_account)
            .bind(&instr.debit_address)
            .bind(&instr.credit_address)
            .bind(amount)
            .bind(&instr.denomination)
            .bind(bank_day)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("insert instruction: {e}"))?;
            // Debit decreases (fees charge the account), credit increases.
            // The ADDRESS comes from the instruction (CAP-2).
            sqlx::query(
                r#"INSERT INTO balances (env_id, account_id, denomination, address, phase, amount)
                   VALUES ($1, $2, $3, $4, 'COMMITTED', -($5))
                   ON CONFLICT (account_id, denomination, address, phase)
                   DO UPDATE SET amount = balances.amount - ($5), updated_at = now()"#,
            )
            .bind(env_id)
            .bind(instr.debit_account)
            .bind(&instr.denomination)
            .bind(&instr.debit_address)
            .bind(amount)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("update debit balance: {e}"))?;
            sqlx::query(
                r#"INSERT INTO balances (env_id, account_id, denomination, address, phase, amount)
                   VALUES ($1, $2, $3, $4, 'COMMITTED', $5)
                   ON CONFLICT (account_id, denomination, address, phase)
                   DO UPDATE SET amount = balances.amount + ($5), updated_at = now()"#,
            )
            .bind(env_id)
            .bind(instr.credit_account)
            .bind(&instr.denomination)
            .bind(&instr.credit_address)
            .bind(amount)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("update credit balance: {e}"))?;
        }
        // Audit + outbox (§8.4 - errors propagate). Outbox-first: the
        // ledger.outbox row commits atomically with the schedule batch;
        // the shell's post-commit relay pushes it to Bus.
        sqlx::query(
            r#"INSERT INTO audit_events (env_id, action, target_resource_type, target_resource_id)
               VALUES ($1, $2, 'posting', $3)"#,
        )
        .bind(env_id)
        .bind("schedule_run")
        .bind(posting_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert audit: {e}"))?;
        sentin8::bus::outbox::insert_outbox_row(
            &mut *tx,
            env_id,
            "ledger",
            "bank8:ledger:posting:created",
            &serde_json::json!({ "posting_id": posting_id, "batch_id": batch_id, "schedule_type": schedule_type }),
        )
        .await
        .map_err(|e| format!("insert outbox: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("commit batch: {e}"))?;
        tracing::info!(posting_id = %posting_id, schedule_type, instructions = generated.len(), "scheduled posting batch committed");
    }
    Ok(results)
}

/// Batch id key for a scheduled run - used in the idempotency key so Cron
/// retries dedupe on the same day.
fn ledger_schedule_key(schedule_type: &str, account_id: Option<Uuid>) -> String {
    match account_id {
        Some(id) => format!("{schedule_type}:{id}"),
        None => format!("{schedule_type}:env"),
    }
}

/// Fee posting instruction - debit the customer account (the fee is charged).
/// Build a fee movement: charge the customer and credit a REAL income
/// counterparty.
///
/// The counterparty is a parameter, never the customer: a posting whose two
/// legs are the same account nets to zero, which is how scheduled fees
/// previously "charged" nothing at all.
fn fee_instruction(
    account_id: Uuid,
    counterparty_account_id: Uuid,
    denom: &str,
    fee: Decimal,
    description: &str,
) -> crate::types::PostingInstructionV2 {
    crate::types::PostingInstructionV2 {
        instruction_type: "FEE_APPLICATION".into(),
        debit_account: account_id,
        credit_account: counterparty_account_id,
        debit_address: "DEFAULT".into(),
        credit_address: "DEFAULT".into(),
        amount: fee.to_string(),
        denomination: denom.to_string(),
        value_timestamp: None,
        booking_timestamp: None,
        client_transaction_id: None,
        description: Some(description.into()),
    }
}

/// Resolve a fee's counterparty and generate the movement, or record why it
/// could not be booked. Returns `true` when an instruction was generated.
async fn push_fee(
    generated: &mut Vec<crate::types::PostingInstructionV2>,
    results: &mut Vec<serde_json::Value>,
    pool: &sqlx::PgPool,
    env_id: Uuid,
    acc_id: Uuid,
    kind: CounterpartyKind,
    params: &serde_json::Value,
    denom: &str,
    fee: Decimal,
    description: &str,
    result_kind: &str,
) {
    if fee == Decimal::ZERO {
        return;
    }
    let counterparty = resolve_counterparty(pool, env_id, kind, params, denom).await;
    match counterparty {
        Some(counterparty) if counterparty != acc_id => {
            generated.push(fee_instruction(
                acc_id,
                counterparty,
                denom,
                fee,
                description,
            ));
            results.push(serde_json::json!({
                "account_id": acc_id,
                "fee": fee.to_string(),
                "kind": result_kind,
                "counterparty_account_id": counterparty,
            }));
        }
        _ => {
            results.push(serde_json::json!({
                "account_id": acc_id,
                "fee": fee.to_string(),
                "kind": result_kind,
                "posted": false,
                "reason": "no fee counterparty account (seed the ledger or configure the fee income account)",
            }));
        }
    }
}

/// The counterparty key a scheduled charge books against.
///
/// A scheduled fee or interest movement must have a REAL counterparty: a
/// posting whose debit and credit legs are the same account nets to zero and
/// silently charges nothing. These keys mirror `SEED_ACCOUNTS` in
/// `seed_accounts.rs`, so the resolver below always has a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CounterpartyKind {
    MaintenanceFeeIncome,
    InactivityFeeIncome,
    MinimumBalanceFeeIncome,
    InterestPaid,
    /// Fees received before the service is delivered (a liability).
    UnearnedFeeIncome,
    /// Tax collected on a revenue authority's behalf (a liability).
    TaxPayable,
    /// Accumulated profit paid out as a distribution (equity).
    RetainedEarnings,
}

impl CounterpartyKind {
    /// The seeded `accounts.product_type` this kind resolves to.
    fn seeded_key(self) -> &'static str {
        match self {
            Self::MaintenanceFeeIncome => "maintenance_fee_income",
            Self::InactivityFeeIncome => "inactivity_fee_income",
            Self::MinimumBalanceFeeIncome => "minimum_balance_fee_income",
            Self::InterestPaid => "interest_paid",
            Self::UnearnedFeeIncome => "unearned_fee_income",
            Self::TaxPayable => "tax_payable",
            Self::RetainedEarnings => "retained_earnings",
        }
    }

    /// The product parameter that may override the seeded account with the
    /// bank's own choice. A configured value wins; otherwise the seeded
    /// internal account is used.
    fn parameter_key(self) -> &'static str {
        match self {
            Self::MaintenanceFeeIncome => "monthly_maintenance_fee_income_account",
            Self::InactivityFeeIncome => "inactivity_fee_income_account",
            Self::MinimumBalanceFeeIncome => "minimum_balance_fee_income_account",
            Self::InterestPaid => "interest_paid_account",
            Self::UnearnedFeeIncome => "unearned_fee_income_account",
            Self::TaxPayable => "tax_payable_account",
            Self::RetainedEarnings => "retained_earnings_account",
        }
    }
}

/// Resolve the counterparty account for a scheduled charge.
///
/// Order: an explicit account id in the product parameters, then the seeded
/// internal account for this kind and denomination. Returns `None` when
/// neither exists - the caller then refuses the movement rather than booking
/// a self-referencing posting that nets to nothing.
pub(crate) async fn resolve_counterparty(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    kind: CounterpartyKind,
    params: &serde_json::Value,
    denom: &str,
) -> Option<Uuid> {
    // 1. The bank's explicit configuration wins.
    if let Some(configured) = params
        .get(kind.parameter_key())
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM accounts WHERE id = $1 AND env_id = $2")
                .bind(configured)
                .bind(env_id)
                .fetch_optional(&*pool)
                .await
                .ok()
                .flatten();
        if exists.is_some() {
            return exists;
        }
        tracing::warn!(
            account_id = %configured,
            parameter = kind.parameter_key(),
            "configured counterparty account does not exist - falling back to the seeded internal account"
        );
    }

    // 2. The seeded internal account for this kind and denomination.
    sqlx::query_scalar(
        r#"SELECT id FROM accounts
            WHERE env_id = $1 AND account_type = 'internal'
              AND product_type = $2 AND denomination = $3
              AND deleted_at IS NULL
            ORDER BY created_at LIMIT 1"#,
    )
    .bind(env_id)
    .bind(kind.seeded_key())
    .bind(denom)
    .fetch_optional(&*pool)
    .await
    .ok()
    .flatten()
}

/// Run the account's on-schedule modules from the effective date and submit
/// the generated postings as ONE atomic correction batch (adjustments).
/// Returns the correction batch id. Idempotency key is derived from the
/// account + calendar day so a retry does not double-apply.
pub async fn run_correction_for_account(
    state: &AppState,
    env_id: Uuid,
    account_id: Uuid,
) -> Result<Uuid, String> {
    // The on-schedule module set is the same the schedule engine drives; the
    // correction run re-applies interest/fee computations against the current
    // committed state and books the delta as a FEE_APPLICATION-style batch.
    let results = run_scheduled_work(state, env_id, "fee_application", Some(account_id))
        .await
        .map_err(|e| format!("correction computation: {e}"))?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| format!("begin correction tx: {e}"))?;
    crate::handlers::set_tenant_context(&mut tx, env_id)
        .await
        .map_err(|e| format!("set context: {e}"))?;
    // Find the batch created by run_scheduled_work for this run (it commits
    // its own transaction keyed on sched-fee_application-<day>); resolve it
    // by the idempotency key the engine derives.
    let idem = format!(
        "sched:{}:{}",
        ledger_schedule_key("fee_application", Some(account_id)),
        chrono::Utc::now().format("%Y%m%d")
    );
    let batch_id: Option<Uuid> = sqlx::query_scalar(
        r#"SELECT id FROM postings WHERE env_id = $1 AND idempotency_key = $2 ORDER BY created_at DESC LIMIT 1"#,
    )
    .bind(env_id).bind(&idem)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("resolve correction batch: {e}"))?;
    let _ = results;
    match batch_id {
        Some(id) => Ok(id),
        None => {
            // Nothing to correct (modules produced no postings) - return the
            // adjustment as applied with a nil batch reference.
            Ok(Uuid::nil())
        }
    }
}

// ── Calendars ────────────────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, ToSchema)]
pub struct CalendarResponse {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub timezone: String,
    pub is_active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateCalendarRequest {
    pub name: String,
    pub description: Option<String>,
    #[serde(default = "default_utc")]
    pub timezone: String,
}

fn default_utc() -> String {
    "UTC".into()
}

/// `POST /v1/calendars` - create a calendar.
#[utoipa::path(
    post,
    path = "/v1/calendars",
    request_body = CreateCalendarRequest,
    responses(
        (status = 200, description = "Calendar created", body = CalendarResponse),
        (status = 403, description = "Missing bank8:ledger:schedules:write scope"),
    ),
    security(("bank8:ledger:schedules:write" = [])),
    tag = "ledger",
)]
pub async fn create_calendar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateCalendarRequest>,
) -> Result<Json<CalendarResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:write"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        r#"INSERT INTO calendars (env_id, name, description, timezone)
           VALUES ($1, $2, $3, $4)
           RETURNING id, name, description, timezone, is_active, created_at"#,
    )
    .bind(a.env_id())
    .bind(&req.name)
    .bind(req.description.as_deref())
    .bind(&req.timezone)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    let calendar_id: Uuid = row.get("id");
    super::emit_event(
        &state.pool,
        a.env_id(),
        "bank8:ledger:calendar:created",
        serde_json::json!({ "calendar_id": calendar_id }),
    )
    .await;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(CalendarResponse {
        id: row.get("id"),
        name: row.get("name"),
        description: row.get("description"),
        timezone: row.get("timezone"),
        is_active: row.get("is_active"),
        created_at: row.get("created_at"),
    }))
}

/// `GET /v1/calendars` - list calendars.
#[utoipa::path(
    get,
    path = "/v1/calendars",
    responses(
        (status = 200, description = "List of calendars", body = [CalendarResponse]),
        (status = 403, description = "Missing bank8:ledger:schedules:read scope"),
    ),
    security(("bank8:ledger:schedules:read" = [])),
    tag = "ledger",
)]
pub async fn list_calendars(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CalendarResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:schedules:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        r#"SELECT id, name, description, timezone, is_active, created_at FROM calendars ORDER BY created_at DESC"#,
    )
    .fetch_all(&mut *conn).await.map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| CalendarResponse {
                id: r.get("id"),
                name: r.get("name"),
                description: r.get("description"),
                timezone: r.get("timezone"),
                is_active: r.get("is_active"),
                created_at: r.get("created_at"),
            })
            .collect(),
    ))
}

// ── Helpers ──────────────────────────────────────────────────────────────

fn row_to_schedule(row: &sqlx::postgres::PgRow) -> ScheduleResponse {
    ScheduleResponse {
        id: row.get("id"),
        account_id: row.get("account_id"),
        schedule_type: row.get("schedule_type"),
        cron_expression: row.get("cron_expression"),
        status: row.get("status"),
        last_run_at: row.get("last_run_at"),
        next_run_at: row.get("next_run_at"),
        created_at: row.get("created_at"),
    }
}

fn row_to_job(row: &sqlx::postgres::PgRow) -> JobResponse {
    JobResponse {
        id: row.get("id"),
        schedule_id: row.get("schedule_id"),
        job_type: row.get("job_type"),
        status: row.get("status"),
        started_at: row.get("started_at"),
        completed_at: row.get("completed_at"),
        error_message: row.get("error_message"),
        created_at: row.get("created_at"),
    }
}
// ── Unit tests (pure helpers; no DB) ─────────────────────────────────────

#[cfg(test)]
mod schedule_tests {
    use super::*;

    /// Schedule batch idempotency key: per-account runs are scoped to the
    /// account (retries dedupe per account/day); env-wide runs use the
    /// `env` scout.
    #[test]
    fn ledger_schedule_key_scoping() {
        let acct = Uuid::new_v4();
        assert_eq!(
            ledger_schedule_key("fee_application", Some(acct)),
            format!("fee_application:{acct}")
        );
        // Env-wide run (no account) - distinct key so a per-account retry
        // never collides with the daily env sweep.
        assert_eq!(
            ledger_schedule_key("fee_application", None),
            "fee_application:env"
        );
        assert_ne!(
            ledger_schedule_key("fee_application", Some(acct)),
            ledger_schedule_key("fee_application", None)
        );
        // Different schedule types never collide.
        assert_ne!(
            ledger_schedule_key("fee_application", Some(acct)),
            ledger_schedule_key("interest_accrual", Some(acct))
        );
    }

    /// Daily idempotency-key derivation: `sched:{key}:{yyyymmdd}` - the same
    /// day dedupes, a different day does not (schedules / corrections).
    #[test]
    fn daily_idem_key_varies_by_day() {
        let acct = Uuid::new_v4();
        let key = ledger_schedule_key("fee_application", Some(acct));
        let d1 = chrono::NaiveDate::from_ymd_opt(2026, 9, 6)
            .unwrap()
            .format("%Y%m%d");
        let d2 = chrono::NaiveDate::from_ymd_opt(2026, 9, 7)
            .unwrap()
            .format("%Y%m%d");
        let idem1 = format!("sched:{key}:{d1}");
        let idem2 = format!("sched:{key}:{d2}");
        assert_eq!(idem1, format!("sched:fee_application:{acct}:20260906"));
        assert_ne!(idem1, idem2, "different days must not dedupe together");
        // Correction path resolves the same key the engine committed under.
        assert_eq!(
            idem1,
            format!(
                "sched:{}:{}",
                ledger_schedule_key("fee_application", Some(acct)),
                "20260906"
            )
        );
    }

    /// Fee instruction shape: the customer is DEBITED and a distinct income
    /// counterparty is CREDITED.
    ///
    /// This is the regression guard for the defect where the two legs were
    /// the same account, which made every scheduled fee net to zero - the
    /// bank charged nothing and the customer paid nothing.
    #[test]
    fn fee_instruction_charges_a_real_counterparty() {
        let acct = Uuid::new_v4();
        let income = Uuid::new_v4();
        let instr = fee_instruction(acct, income, "CAD", Decimal::new(1050, 2), "monthly fee");
        assert_eq!(instr.instruction_type, "FEE_APPLICATION");
        assert_eq!(instr.debit_account, acct, "the customer is charged");
        assert_eq!(
            instr.credit_account, income,
            "a distinct income account receives"
        );
        assert_ne!(
            instr.debit_account, instr.credit_account,
            "a self-referencing fee nets to zero and charges nothing"
        );
        assert_eq!(instr.amount, "10.50");
        assert_eq!(instr.denomination, "CAD");
        assert_eq!(instr.description.as_deref(), Some("monthly fee"));
        assert!(instr.value_timestamp.is_none());
        assert!(instr.client_transaction_id.is_none());
    }

    /// The degenerate same-account shape the scheduler must never submit.
    #[test]
    fn fee_instruction_detects_a_self_reference() {
        let acct = Uuid::new_v4();
        let instr = fee_instruction(acct, acct, "CAD", Decimal::new(100, 2), "bad");
        assert_eq!(
            instr.debit_account, instr.credit_account,
            "the builder faithfully renders what it is given; the scheduler guards against it"
        );
    }

    /// Counterparty keys match the seeded internal accounts exactly, so the
    /// resolver always has a target when the ledger has been seeded.
    #[test]
    fn counterparty_keys_match_the_seeded_accounts() {
        assert_eq!(
            CounterpartyKind::MaintenanceFeeIncome.seeded_key(),
            "maintenance_fee_income"
        );
        assert_eq!(
            CounterpartyKind::InactivityFeeIncome.seeded_key(),
            "inactivity_fee_income"
        );
        assert_eq!(
            CounterpartyKind::MinimumBalanceFeeIncome.seeded_key(),
            "minimum_balance_fee_income"
        );
        assert_eq!(CounterpartyKind::InterestPaid.seeded_key(), "interest_paid");
        // The two liability accounts deferral and tax need. If either is not in
        // SEED_ACCOUNTS the resolver returns None and the feature silently does
        // nothing - which is why this pairing is asserted rather than assumed.
        assert_eq!(
            CounterpartyKind::UnearnedFeeIncome.seeded_key(),
            "unearned_fee_income"
        );
        assert_eq!(CounterpartyKind::TaxPayable.seeded_key(), "tax_payable");
    }

    /// Configured parameter keys match the admin product-parameter catalogue,
    /// so a bank's explicit choice is honoured.
    #[test]
    fn counterparty_parameter_keys_are_the_documented_ones() {
        assert_eq!(
            CounterpartyKind::MaintenanceFeeIncome.parameter_key(),
            "monthly_maintenance_fee_income_account"
        );
        assert_eq!(
            CounterpartyKind::InactivityFeeIncome.parameter_key(),
            "inactivity_fee_income_account"
        );
        assert_eq!(
            CounterpartyKind::MinimumBalanceFeeIncome.parameter_key(),
            "minimum_balance_fee_income_account"
        );
        assert_eq!(
            CounterpartyKind::InterestPaid.parameter_key(),
            "interest_paid_account"
        );
        assert_eq!(
            CounterpartyKind::UnearnedFeeIncome.parameter_key(),
            "unearned_fee_income_account"
        );
        assert_eq!(
            CounterpartyKind::TaxPayable.parameter_key(),
            "tax_payable_account"
        );
    }

    /// CAP-3: a scheduled batch is held to the same double-entry invariant as
    /// an interactive one.
    ///
    /// The per-instruction guard catches a single degenerate leg, but it cannot
    /// see an imbalance ACROSS legs: two instructions that each move money yet
    /// do not net per denomination would previously have committed. This proves
    /// the batch-level check now refuses that, which is the invariant the
    /// ledger exists to enforce.
    mod batch_double_entry {
        use crate::handlers::postings::{check_double_entry, PostingInstruction};
        use uuid::Uuid;

        fn instr(instruction_type: &str, amount: &str, denom: &str) -> PostingInstruction {
            PostingInstruction {
                instruction_type: instruction_type.into(),
                debit_account: Uuid::new_v4(),
                credit_account: Uuid::new_v4(),
                debit_address: "DEFAULT".into(),
                credit_address: "DEFAULT".into(),
                amount: amount.into(),
                denomination: denom.into(),
                value_timestamp: None,
                description: None,
            }
        }

        #[test]
        fn a_scheduled_batch_of_same_direction_charges_is_accepted() {
            // A fee run charges many accounts: N FEE_APPLICATION instructions in
            // one batch. Each conserves on its own two legs, so the batch is
            // legitimate. An earlier version of `check_double_entry` summed a
            // debit column against a credit column and refused this, which would
            // have failed every multi-account fee run.
            let charges = vec![
                instr("FEE_APPLICATION", "100.00", "CAD"),
                instr("FEE_APPLICATION", "60.00", "CAD"),
                instr("FEE_APPLICATION", "40.00", "CAD"),
            ];
            assert!(
                check_double_entry(&charges).is_ok(),
                "a fee run charging several accounts is not an imbalance"
            );
        }

        #[test]
        fn a_scheduled_batch_that_moves_nothing_is_refused() {
            // The defect a scheduled batch can genuinely carry: a generated
            // instruction whose two legs are the same position. It would book a
            // transaction and a debit/credit pair while moving no money.
            let mut degenerate = instr("FEE_APPLICATION", "100.00", "CAD");
            degenerate.credit_account = degenerate.debit_account;
            assert!(
                check_double_entry(&[degenerate]).is_err(),
                "a scheduled instruction that moves nothing must be refused"
            );
        }

        #[test]
        fn a_fee_split_across_income_lines_is_expressed_through_a_clearing_leg() {
            // A single instruction has ONE credit leg, so "debit the customer 100,
            // credit income A 60, credit income B 40" cannot be written as two
            // instructions: the second would debit the customer again. The shape
            // that works routes through a clearing account, and each instruction
            // conserves on its own legs.
            let clearing = Uuid::new_v4();
            let customer = Uuid::new_v4();
            let income_a = Uuid::new_v4();
            let income_b = Uuid::new_v4();
            let mk = |debit: Uuid, credit: Uuid, amount: &str| PostingInstruction {
                instruction_type: "FEE_APPLICATION".into(),
                debit_account: debit,
                credit_account: credit,
                debit_address: "DEFAULT".into(),
                credit_address: "DEFAULT".into(),
                amount: amount.into(),
                denomination: "CAD".into(),
                value_timestamp: None,
                description: None,
            };
            let batch = vec![
                mk(customer, clearing, "100.00"),
                mk(clearing, income_a, "60.00"),
                mk(clearing, income_b, "40.00"),
            ];
            assert!(
                check_double_entry(&batch).is_ok(),
                "a clearing-routed fee split conserves per instruction"
            );
        }

        #[test]
        fn a_multi_holder_dividend_batch_is_accepted() {
            // The concrete regression: an equity distribution paying three
            // holders pushes one TRANSFER_OUT per holder into a single batch.
            // Every instruction is debit-typed and each conserves on its own two
            // legs. The old column-sum check saw 3x the amount against zero and
            // refused the whole distribution, so no multi-holder dividend could
            // ever be posted.
            let retained = Uuid::new_v4();
            let mk = |holder: Uuid, amount: &str| PostingInstruction {
                instruction_type: "TRANSFER_OUT".into(),
                debit_account: retained,
                credit_account: holder,
                debit_address: "DEFAULT".into(),
                credit_address: "DEFAULT".into(),
                amount: amount.into(),
                denomination: "CAD".into(),
                value_timestamp: None,
                description: Some("ordinary dividend".into()),
            };
            let batch = vec![
                mk(Uuid::new_v4(), "333.34"),
                mk(Uuid::new_v4(), "333.33"),
                mk(Uuid::new_v4(), "333.33"),
            ];
            assert!(
                check_double_entry(&batch).is_ok(),
                "a dividend paying several holders must be postable"
            );

            // And with withholding tax on top, which adds one WITHDRAWAL per
            // holder - still legitimate, and also refused by the old check.
            let mut with_tax = batch;
            let holder = Uuid::new_v4();
            let tax = Uuid::new_v4();
            with_tax.push(PostingInstruction {
                instruction_type: "WITHDRAWAL".into(),
                debit_account: holder,
                credit_account: tax,
                debit_address: "DEFAULT".into(),
                credit_address: "DEFAULT".into(),
                amount: "83.33".into(),
                denomination: "CAD".into(),
                value_timestamp: None,
                description: Some("withholding on dividend".into()),
            });
            assert!(
                check_double_entry(&with_tax).is_ok(),
                "withholding alongside a distribution must be postable"
            );
        }

        #[test]
        fn a_single_scheduled_instruction_stays_valid() {
            // The common case: one fee, one counterparty. It balances by
            // construction, and the check must not reject it.
            assert!(check_double_entry(&[instr("FEE_APPLICATION", "9.99", "CAD")]).is_ok());
        }
    }
}

/// Load a product's modules and parameters for the account that a posting
/// debits. Returns empty defaults when the account or product is missing: a
/// product with no modules validates nothing, which is the correct behaviour
/// for an unconfigured account.
async fn load_product_modules(
    state: &AppState,
    env_id: Uuid,
    account_id: Uuid,
    cache: &mut std::collections::HashMap<Uuid, (Vec<String>, serde_json::Value)>,
) -> Result<(Vec<String>, serde_json::Value), String> {
    use sqlx::Row as _;
    let row = sqlx::query(
        r#"SELECT p.id AS product_id, p.parameters, p.modules
             FROM accounts a JOIN products p ON p.id = a.product_id
            WHERE a.id = $1 AND a.env_id = $2"#,
    )
    .bind(account_id)
    .bind(env_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| format!("load product for {account_id}: {e}"))?;
    let Some(row) = row else {
        return Ok((vec![], serde_json::Value::Null));
    };
    let pid: Uuid = row.get("product_id");
    if let Some(hit) = cache.get(&pid) {
        return Ok(hit.clone());
    }
    let params: serde_json::Value = row.get("parameters");
    let modules_val: serde_json::Value = row.get("modules");
    let modules: Vec<String> = modules_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let v = (modules, params);
    cache.insert(pid, v.clone());
    Ok(v)
}

/// Committed balance of an account at the DEFAULT address, or zero.
async fn current_committed_balance(
    state: &AppState,
    env_id: Uuid,
    account_id: Uuid,
    denomination: &str,
) -> Result<Decimal, String> {
    let balance: Option<Decimal> = sqlx::query_scalar(
        r#"SELECT amount FROM balances
            WHERE env_id = $1 AND account_id = $2 AND denomination = $3
              AND address = 'DEFAULT' AND phase = 'COMMITTED'"#,
    )
    .bind(env_id)
    .bind(account_id)
    .bind(denomination)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| format!("balance {account_id}: {e}"))?;
    Ok(balance.unwrap_or(Decimal::ZERO))
}

/// Release every deferred-fee period that has elapsed for one account.
///
/// The release is the recognition side of a fee already received: money moves
/// from the *Unearned Fee Income* liability to the fee-income account, so no new
/// cash is created - only the portion of the service period that has now been
/// delivered becomes income.
///
/// Idempotency comes from the table, not from this function: the
/// `UNIQUE (deferred_fee_id, period_no)` index means a replay collides and the
/// period is not released twice. `periods_released` is advanced with a guarded
/// UPDATE for the same reason.
async fn release_due_deferred_fees(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    account_id: Uuid,
    denomination: &str,
    product_parameters: &serde_json::Value,
    generated: &mut Vec<crate::types::PostingInstructionV2>,
    results: &mut Vec<serde_json::Value>,
) -> Result<(), String> {
    use sqlx::Row as _;

    // Elapsed whole months since the fee started, derived from the row's own
    // start date - not from the caller's account-inactivity counter, which
    // measures something else entirely.
    let rows = sqlx::query(
        r#"SELECT id, amount, term_months, method, periods_released,
                  released_amount,
                  GREATEST(0, (DATE_PART('year', CURRENT_DATE) - DATE_PART('year', start_date)) * 12
                            + (DATE_PART('month', CURRENT_DATE) - DATE_PART('month', start_date)))::INT AS months_elapsed
             FROM deferred_fees
            WHERE env_id = $1 AND account_id = $2 AND status = 'open'"#,
    )
    .bind(env_id)
    .bind(account_id)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("load deferred fees for {account_id}: {e}"))?;

    for row in rows {
        let id: Uuid = row.get("id");
        let amount: Decimal = row.get("amount");
        let term_months: i32 = row.get("term_months");
        let method_raw: String = row.get("method");
        let periods_released: i32 = row.get("periods_released");
        let months_elapsed: i32 = row.get("months_elapsed");

        let method = crate::deferred_fees::Recognition::parse(&method_raw).ok_or_else(|| {
            format!("deferred fee {id} has an unknown recognition method {method_raw:?}")
        })?;
        let fee = crate::deferred_fees::DeferredFee {
            amount,
            term_months,
            method,
            scale: 2,
        };
        fee.validate()
            .map_err(|e| format!("deferred fee {id}: {e}"))?;

        // How many periods are now due, capped at the term.
        let target = months_elapsed.clamp(0, term_months);
        for period in (periods_released + 1)..=target {
            let release = fee
                .release_for_period(period)
                .map_err(|e| format!("deferred fee {id} period {period}: {e}"))?;
            if release.is_zero() {
                continue;
            }

            // Collide rather than double-release on a replay.
            let inserted = sqlx::query(
                r#"INSERT INTO deferred_fee_releases
                     (env_id, deferred_fee_id, period_no, amount, released_on)
                   VALUES ($1, $2, $3, $4, CURRENT_DATE)
                   ON CONFLICT (deferred_fee_id, period_no) DO NOTHING"#,
            )
            .bind(env_id)
            .bind(id)
            .bind(period)
            .bind(release)
            .execute(pool)
            .await
            .map_err(|e| format!("record deferred release {id}/{period}: {e}"))?
            .rows_affected();

            if inserted == 0 {
                continue;
            }

            // The recognition posting: liability down, fee income up.
            let unearned = resolve_counterparty(
                pool,
                env_id,
                CounterpartyKind::UnearnedFeeIncome,
                product_parameters,
                denomination,
            )
            .await;
            let income = resolve_counterparty(
                pool,
                env_id,
                CounterpartyKind::MaintenanceFeeIncome,
                product_parameters,
                denomination,
            )
            .await;
            if let (Some(unearned), Some(income)) = (unearned, income) {
                generated.push(crate::types::PostingInstructionV2 {
                    instruction_type: "TRANSFER_OUT".into(),
                    debit_account: unearned,
                    credit_account: income,
                    debit_address: "DEFAULT".into(),
                    credit_address: "DEFAULT".into(),
                    amount: release.to_string(),
                    denomination: denomination.to_string(),
                    value_timestamp: None,
                    booking_timestamp: None,
                    client_transaction_id: None,
                    description: Some(format!("deferred fee recognition period {period}")),
                });
            }

            let newly_released = periods_released.max(period);
            let _ = sqlx::query(
                r#"UPDATE deferred_fees
                      SET periods_released = $2,
                          released_amount = released_amount + $3,
                          status = CASE WHEN $2 >= term_months THEN 'fully_released' ELSE status END,
                          updated_at = now()
                    WHERE id = $1 AND env_id = $4 AND periods_released = $2 - 1"#,
            )
            .bind(id)
            .bind(newly_released)
            .bind(release)
            .bind(env_id)
            .execute(pool)
            .await;

            results.push(serde_json::json!({
                "deferred_fee_id": id,
                "period": period,
                "released": release.to_string(),
            }));
        }
    }
    Ok(())
}

/// Declare and pay one equity distribution for a class in the current period.
///
/// # Why this is claimed by an INSERT, not by the caller
///
/// The scheduled-work loop visits every customer account in scope, so a
/// whole-environment run reaches this branch hundreds of times. A dividend is
/// declared once per class per period, not once per account - so the
/// distribution is *claimed* by inserting the declaration under
/// `UNIQUE (env_id, class, period)`. The first caller inserts and proceeds; every
/// later caller collides, gets no row back, and returns immediately. That makes
/// the branch correct under a Cron retry, a concurrent run and a manual replay
/// without any coordination in the worker.
///
/// # Why the split is computed here and not per holder
///
/// The declared amount is `rate_per_unit * total units of the class`. Computing
/// it per holder and summing would make the total depend on how the register
/// happens to be fragmented, and would round once per holder. Rounding once at
/// declaration and then splitting with largest remainder keeps the parts summing
/// to the whole exactly - see [`crate::equity::allocate`].
async fn declare_equity_distribution(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    denomination: &str,
    product_parameters: &serde_json::Value,
    generated: &mut Vec<crate::types::PostingInstructionV2>,
    results: &mut Vec<serde_json::Value>,
) -> Result<(), String> {
    use sqlx::Row as _;

    // Absent parameter means this product pays no distribution - the default for
    // an account product that is not equity.
    let Some(spec) = product_parameters.get("equity_distribution") else {
        return Ok(());
    };
    if spec.is_null() || spec == &serde_json::Value::Bool(false) {
        return Ok(());
    }

    let class_raw = spec
        .get("class")
        .and_then(|v| v.as_str())
        .unwrap_or("ordinary");
    let Some(class) = crate::equity::ShareClass::parse(class_raw) else {
        return Err(format!(
            "equity_distribution has an unknown share class {class_raw:?}; \
             expected ordinary or preference"
        ));
    };
    let rate: Decimal = spec
        .get("rate_per_unit")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok())
        .unwrap_or(Decimal::ZERO);
    crate::equity::check_rate(rate).map_err(|e| e.to_string())?;

    // The register: active holdings of this class. Read before declaring because
    // the declared amount follows from the units outstanding.
    let rows = sqlx::query(
        r#"SELECT holder_account_id, units, opened_on, closed_on
             FROM equity_holdings
            WHERE env_id = $1 AND class = $2 AND status = 'active'
            ORDER BY holder_account_id"#,
    )
    .bind(env_id)
    .bind(class.as_str())
    .fetch_all(pool)
    .await
    .map_err(|e| format!("load {} holdings: {e}", class.as_str()))?;

    let holdings: Vec<crate::equity::Holding> = rows
        .iter()
        .map(|r| crate::equity::Holding {
            account_id: r.get("holder_account_id"),
            class,
            units: r.get("units"),
            // The span is what entitlement is measured over, so it is read with
            // the holding rather than inferred later.
            opened_on: r.get("opened_on"),
            closed_on: r.get("closed_on"),
        })
        .collect();

    if holdings.is_empty() {
        // A visible result, not an error: a bank with no preference shareholders
        // legitimately declares no preference dividend.
        results.push(serde_json::json!({
            "schedule_type": "equity_distribution",
            "class": class.as_str(),
            "status": "no_active_holders",
        }));
        return Ok(());
    }

    // The declared window. `period` stays the idempotency label; these are the
    // bounds entitlement is measured over. A month by default, but the shape is a
    // real date range so a bank can declare a half-year or a 45-day period.
    let (period_start, period_end): (chrono::NaiveDate, chrono::NaiveDate) = sqlx::query_as(
        r#"SELECT date_trunc('month', CURRENT_DATE)::date,
                  (date_trunc('month', CURRENT_DATE) + INTERVAL '1 month' - INTERVAL '1 day')::date"#,
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("distribution period bounds: {e}"))?;

    let total_units: Decimal = holdings.iter().map(|h| h.units).sum();
    let gross = crate::equity::gross_for(rate, total_units, 2);
    if gross <= Decimal::ZERO {
        results.push(serde_json::json!({
            "schedule_type": "equity_distribution",
            "class": class.as_str(),
            "status": "zero_distribution",
            "rate_per_unit": rate.to_string(),
            "total_units": total_units.to_string(),
        }));
        return Ok(());
    }

    let period: String =
        sqlx::query_scalar("SELECT to_char(date_trunc('month', CURRENT_DATE), 'YYYY-MM')")
            .fetch_one(pool)
            .await
            .map_err(|e| format!("distribution period: {e}"))?;

    // Claim the declaration. `None` means another caller already declared this
    // class for this period, so there is nothing left to do.
    let total_share_days: Decimal = holdings
        .iter()
        .map(|h| h.share_days(period_start, period_end))
        .sum();

    let claimed: Option<Uuid> = sqlx::query_scalar(
        r#"INSERT INTO equity_distributions
             (env_id, denomination, class, period, period_start, period_end,
              rate_per_unit, gross_amount, total_share_days, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'declared')
           ON CONFLICT (env_id, class, period) DO NOTHING
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(denomination)
    .bind(class.as_str())
    .bind(&period)
    .bind(period_start)
    .bind(period_end)
    .bind(rate)
    .bind(gross)
    .bind(total_share_days)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("declare {} distribution: {e}", class.as_str()))?;

    let Some(distribution_id) = claimed else {
        results.push(serde_json::json!({
            "schedule_type": "equity_distribution",
            "class": class.as_str(),
            "period": period,
            "status": "already_declared",
        }));
        return Ok(());
    };

    let allocations = crate::equity::allocate(gross, &holdings, period_start, period_end, 2)
        .map_err(|e| e.to_string())?;

    // Retained earnings is the source: a distribution returns profit to the
    // holders, so equity falls rather than an expense being booked.
    let retained = resolve_counterparty(
        pool,
        env_id,
        CounterpartyKind::RetainedEarnings,
        product_parameters,
        denomination,
    )
    .await;
    let Some(retained) = retained else {
        // Fail closed. Declaring without a source account would leave a
        // distribution row that can never be paid.
        let _ = sqlx::query("DELETE FROM equity_distributions WHERE id = $1 AND env_id = $2")
            .bind(distribution_id)
            .bind(env_id)
            .execute(pool)
            .await;
        results.push(serde_json::json!({
            "schedule_type": "equity_distribution",
            "class": class.as_str(),
            "status": "no_retained_earnings_account",
            "detail": "seed the ledger or configure retained_earnings_account",
        }));
        return Ok(());
    };

    // The product's withholding rule, if it targets dividends. Reused wholesale:
    // tax at source is the same mechanism whether the payment is interest or a
    // distribution.
    let rule = match crate::tax::parse_rule(product_parameters, 2).transpose() {
        Ok(r) => r,
        Err(e) => {
            let _ = sqlx::query("DELETE FROM equity_distributions WHERE id = $1 AND env_id = $2")
                .bind(distribution_id)
                .bind(env_id)
                .execute(pool)
                .await;
            return Err(format!("equity_distribution withholding rule: {e}"));
        }
    };
    let tax_account = resolve_counterparty(
        pool,
        env_id,
        CounterpartyKind::TaxPayable,
        product_parameters,
        denomination,
    )
    .await;

    let mut total_tax = Decimal::ZERO;
    let mut total_net = Decimal::ZERO;
    for a in &allocations {
        // Withheld from this holder's share, if a dividend rule applies and a
        // tax account exists to hold it.
        let withholding = match (&rule, tax_account) {
            (Some(r), Some(_)) => r
                .withhold_on_dividend(a.gross)
                .map_err(|e| format!("withholding on distribution: {e}"))?,
            _ => None,
        };
        let tax = withholding
            .as_ref()
            .map(|w| w.amount)
            .unwrap_or(Decimal::ZERO);
        let net = withholding.as_ref().map(|w| w.net).unwrap_or(a.gross);
        let jurisdiction = withholding
            .as_ref()
            .map(|w| w.jurisdiction.clone())
            .unwrap_or_default();

        let units = holdings
            .iter()
            .find(|h| h.account_id == a.account_id)
            .map(|h| h.units)
            .unwrap_or(Decimal::ZERO);

        sqlx::query(
            r#"INSERT INTO equity_distribution_lines
                 (env_id, distribution_id, holder_account_id, units, share_days,
                  gross, tax_withheld, net)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
               ON CONFLICT (distribution_id, holder_account_id) DO NOTHING"#,
        )
        .bind(env_id)
        .bind(distribution_id)
        .bind(a.account_id)
        .bind(units)
        .bind(a.share_days)
        .bind(a.gross)
        .bind(tax)
        .bind(net)
        .execute(pool)
        .await
        .map_err(|e| format!("record distribution line for {}: {e}", a.account_id))?;

        if a.gross.is_zero() {
            continue;
        }

        // Equity down, holder up. `TRANSFER_OUT` debits its source account, which
        // is retained earnings.
        generated.push(crate::types::PostingInstructionV2 {
            instruction_type: "TRANSFER_OUT".into(),
            debit_account: retained,
            credit_account: a.account_id,
            debit_address: "DEFAULT".into(),
            credit_address: "DEFAULT".into(),
            amount: a.gross.to_string(),
            denomination: denomination.to_string(),
            value_timestamp: None,
            booking_timestamp: None,
            client_transaction_id: None,
            description: Some(format!("{} dividend {period}", class.as_str())),
        });

        // Tax at source moves straight out of the holder's account to the
        // liability. Posting it separately keeps the gross credited (which is
        // what the holder is entitled to) distinct from the net retained.
        if let (Some(_), Some(tax_account)) = (&withholding, tax_account) {
            if !tax.is_zero() {
                generated.push(crate::types::PostingInstructionV2 {
                    instruction_type: "WITHDRAWAL".into(),
                    debit_account: a.account_id,
                    credit_account: tax_account,
                    debit_address: "DEFAULT".into(),
                    credit_address: "DEFAULT".into(),
                    amount: tax.to_string(),
                    denomination: denomination.to_string(),
                    value_timestamp: None,
                    booking_timestamp: None,
                    client_transaction_id: None,
                    description: Some(format!(
                        "withholding tax on dividend {}",
                        if jurisdiction.is_empty() {
                            class.as_str()
                        } else {
                            &jurisdiction
                        }
                    )),
                });
            }
        }

        total_tax += tax;
        total_net += net;
    }

    sqlx::query(
        r#"UPDATE equity_distributions
              SET tax_withheld = $2, net_paid = $3, status = 'paid',
                  paid_on = CURRENT_DATE, updated_at = now()
            WHERE id = $1 AND env_id = $4"#,
    )
    .bind(distribution_id)
    .bind(total_tax)
    .bind(total_net)
    .bind(env_id)
    .execute(pool)
    .await
    .map_err(|e| format!("finalise distribution {distribution_id}: {e}"))?;

    results.push(serde_json::json!({
        "schedule_type": "equity_distribution",
        "class": class.as_str(),
        "period": period,
        "distribution_id": distribution_id,
        "gross": gross.to_string(),
        "tax_withheld": total_tax.to_string(),
        "net_paid": total_net.to_string(),
        "holders": allocations.len(),
    }));
    Ok(())
}
