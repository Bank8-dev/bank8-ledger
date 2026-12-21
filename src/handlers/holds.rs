// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Deposit-hold handlers - the HTTP surface over `ledger.holds`.
//!
//! The arithmetic and every placement/release decision live in
//! `src/holds.rs` (DESIGN.md §3, "Deposit holds"); this module is the
//! request path only: authenticate, gate, transact, persist, emit. A hold
//! reserves balance without moving it - a card authorisation, a pending
//! cheque, a dispute - so the handlers must never touch `balances`; a
//! hold that moved money would be a posting, and a posting cannot be
//! un-posted by a release.
//!
//! Every money column binds `rust_decimal::Decimal` (never `&str`), the
//! outbox row is inserted on the SAME transaction as the domain write
//! (outbox-first), and the availability check runs inside the row-locked
//! window so two concurrent authorisations cannot both see the same
//! spendable money.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use rust_decimal::Decimal;
use serde::Deserialize;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::handlers::{err_db, set_tenant_context_ext, AppState};
use crate::holds::{self, ActiveHold, HoldError};

/// A hold row as the API returns it: the reservation, its reason, the
/// caller's external reference, and its lifecycle stamps.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct HoldResponse {
    pub id: Uuid,
    pub account_id: Uuid,
    pub denomination: String,
    /// Money is a decimal string on the wire (BUSINESS.md rule 10).
    pub amount: Decimal,
    pub reason: String,
    /// The caller's id for this hold (a network authorisation reference).
    /// The pair `(account_id, reason, external_ref)` is unique, so a
    /// retried authorisation updates rather than stacks.
    pub external_ref: Option<String>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub released_at: Option<chrono::DateTime<chrono::Utc>>,
    pub release_reason: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// A placement request. `external_ref` makes the hold idempotent per
/// `(account_id, reason, external_ref)` - a re-sent authorisation for the
/// same reservation returns the existing row instead of stacking a
/// second one.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PlaceHoldRequest {
    pub account_id: Uuid,
    pub denomination: String,
    pub amount: Decimal,
    /// What the hold is for; also part of the idempotency key.
    pub reason: String,
    #[serde(default)]
    pub external_ref: Option<String>,
    /// An authorisation that is never captured expires. `None` means
    /// "no expiry".
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// A release request. The reason is mandatory: history without a reason
/// is not auditable (`src/holds.rs` enforces the same rule).
#[derive(Debug, Deserialize, ToSchema)]
pub struct ReleaseHoldRequest {
    pub release_reason: String,
}

/// `?active_only=true` narrows the list to the set availability counts.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListHoldsQuery {
    #[serde(default)]
    pub active_only: Option<bool>,
    /// The tenant this read is for (platform tenancy contract).
    #[serde(default)]
    pub target_env_id: Option<String>,
}

/// `?denomination=` overrides the account's own denomination when reading
/// availability (an account with no balance row in that currency reads as
/// zero - the same posture as the balances handlers). `?target_env_id=` is
/// the platform tenancy contract: the tenant a service caller acts for.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AvailabilityQuery {
    #[serde(default)]
    pub denomination: Option<String>,
    #[serde(default)]
    pub target_env_id: Option<String>,
}

/// The availability summary: what the customer can actually spend is the
/// balance plus the arranged facility less everything held
/// (`src/holds.rs::available_with_facility`).
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct AvailabilityResponse {
    pub account_id: Uuid,
    pub denomination: String,
    /// The committed balance at `address = 'DEFAULT'`, `phase = 'COMMITTED'`.
    pub balance: Decimal,
    /// The arranged facility the credit engine published against this
    /// account (the credit line's headroom), zero when none is published.
    /// Credit, not cash: the sweep and park reads never count it.
    pub facility: Decimal,
    /// The sum of the active (not released, not expired) holds.
    pub held: Decimal,
    /// `balance + facility - held`, floored at zero - never negative.
    pub available: Decimal,
}

/// A published arranged facility: the credit an account may reserve beyond
/// its own balance (the credit line's headroom on the repayment account).
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct FacilityResponse {
    pub account_id: Uuid,
    pub denomination: String,
    pub amount: Decimal,
    /// Which caller published the figure.
    pub source: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Publish an arranged facility. The credit engine sends the day's headroom
/// (`limit - drawn`) after it issues a certificate or a draw settles; a zero
/// amount withdraws the facility (stored, not deleted, so the last publisher
/// and the time stay visible).
#[derive(Debug, Deserialize, ToSchema)]
pub struct PutFacilityRequest {
    /// Defaults to the account's own denomination.
    #[serde(default)]
    pub denomination: Option<String>,
    pub amount: Decimal,
}

/// The SELECT column list for a hold row, shared by every read handler.
const HOLD_COLUMNS: &str =
    "id, account_id, denomination, amount, reason, external_ref, expires_at, released_at, release_reason, created_at";

/// Map a database row to the API shape.
fn row_to_hold(row: &sqlx::postgres::PgRow) -> HoldResponse {
    HoldResponse {
        id: row.get("id"),
        account_id: row.get("account_id"),
        denomination: row.get("denomination"),
        amount: row.get("amount"),
        reason: row.get("reason"),
        external_ref: row.get("external_ref"),
        expires_at: row.get("expires_at"),
        released_at: row.get("released_at"),
        release_reason: row.get("release_reason"),
        created_at: row.get("created_at"),
    }
}

/// The active-set predicate: not released and not yet expired. Kept in
/// one place so the list filter and the availability sum cannot drift.
///
/// Expiry is measured on the bank's clock (`ledger.bank_now`): an
/// authorisation expires a number of BUSINESS days after it was placed, so a
/// day the bank has advanced releases the holds that day's clock has passed,
/// whether or not the wall clock has caught up.
const ACTIVE_PREDICATE: &str =
    "released_at IS NULL AND (expires_at IS NULL OR expires_at > ledger.bank_now(env_id))";

/// Defence-in-depth (the same §4.3c branch as the balances handlers):
/// a customer holder can only see and place holds on their own customer
/// accounts. Returns `Err(404)` when the account is not the caller's, so
/// existence is not leaked; staff-realm and M2M callers pass through.
async fn verify_holder_account_access(
    conn: &mut sqlx::PgConnection,
    auth: &auth::AuthContext,
    account_id: Uuid,
) -> Result<(), (StatusCode, String)> {
    // The rule is the service's (`auth::is_customer_holder`): a service
    // caller - the authorization switch, the feeds, the sweep - is not a
    // customer holder and reaches any account in the tenant.
    if !crate::auth::is_customer_holder(auth) {
        return Ok(());
    }
    // The owner is the ACTING user (act.sub for CIBA delegates) - the same
    // primitive the accounts handlers resolve callers with.
    let Some(user_id) = auth.claims.acting_user_uuid() else {
        return Err((StatusCode::NOT_FOUND, "account not found".into()));
    };
    let owned: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM accounts WHERE id = $1 AND env_id = sentin8_current_env_id() \
         AND customer_id IS NOT NULL \
         AND customer_id IN (SELECT id FROM customers WHERE sentin8_auth_user_id = $2)",
    )
    .bind(account_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    if owned.is_none() {
        return Err((StatusCode::NOT_FOUND, "account not found".into()));
    }
    Ok(())
}

/// `POST /v1/holds` - place a hold: reserve balance without moving it.
///
/// Runs the availability check from `src/holds.rs` inside the window of a
/// row lock on the account, so a concurrent placement cannot approve on
/// money the first one already reserved. Idempotent per
/// `(account_id, reason, external_ref)`: a re-sent request returns the
/// existing hold (200) rather than a second reservation.
///
/// # Errors
/// - `404` when the account does not exist in this env (or is not the
///   holder caller's own account)
/// - `422` when the amount is not positive or exceeds the available
///   balance (`balance less active holds`) - the pure-rule reason is
///   surfaced verbatim
#[utoipa::path(
    post,
    path = "/v1/holds",
    request_body = PlaceHoldRequest,
    responses(
        (status = 200, description = "Hold placed (or returned idempotently)", body = HoldResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:holds:write"),
        (status = 404, description = "Account not found in this env"),
        (status = 422, description = "Amount not positive, or exceeds availability"),
    ),
    security(("bank8:ledger:holds:write" = [])),
    tag = "holds",
)]
pub async fn place_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PlaceHoldRequest>,
) -> Result<Json<HoldResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:holds:write"),
    )
    .await?;
    // Reject a non-positive amount BEFORE any transaction: the pure rule
    // needs no database, and failing early keeps the connection free.
    if req.amount <= Decimal::ZERO {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            HoldError::NonPositiveAmount { amount: req.amount }.to_string(),
        ));
    }
    // A blank external ref is no ref at all: trim once here so the
    // idempotency lookup and the INSERT agree on what is stored.
    let external_ref: Option<&str> = req
        .external_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // The tenant this hold is for: the caller's own env, or the tenant a
    // service caller names on the platform tenancy contract.
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;
    verify_holder_account_access(&mut tx, &a, req.account_id).await?;

    // Lock the account row for the duration of the check + insert so two
    // concurrent authorisations serialize: the second sees the first's
    // hold in its availability window, never the pre-hold balance.
    let account_denom: Option<String> =
        sqlx::query_scalar("SELECT denomination FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(req.account_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?;
    let account_denom = account_denom.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("account {} not found", req.account_id),
        )
    })?;
    if account_denom != req.denomination {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "denomination mismatch: account holds {account_denom}, hold requested {}",
                req.denomination
            ),
        ));
    }

    // Idempotency: an existing (account, reason, external_ref) hold is
    // returned as-is. A release is history and never re-activates, so a
    // released row with the same key means the CALLER must mint a new
    // external_ref - surfacing the released row would let a settled
    // authorisation be presented twice. A hold with NO external ref is
    // outside the dedupe key entirely (the unique index treats NULL as
    // distinct), so each such request is a new hold - two pending cheques
    // with the same reason must not collapse into one reservation.
    if let Some(ext) = external_ref {
        if let Some(existing) = sqlx::query(&format!(
            "SELECT {HOLD_COLUMNS} FROM holds WHERE account_id = $1 AND reason = $2 AND external_ref = $3"
        ))
        .bind(req.account_id)
        .bind(&req.reason)
        .bind(ext)
        .fetch_optional(&mut *tx)
        .await
        .map_err(err_db)?
        {
            let hold = row_to_hold(&existing);
            if hold.released_at.is_none() {
                return Ok(Json(hold));
            }
            return Err((
                StatusCode::CONFLICT,
                "a hold with this (account, reason, external_ref) was already released; \
             use a new external_ref"
                    .into(),
            ));
        }
    }

    // The committed spendable balance: DEFAULT address, COMMITTED phase -
    // the same position every posting moves (postings.rs balance UPSERT).
    let balance: Option<Decimal> = sqlx::query_scalar(
        "SELECT amount FROM balances \
         WHERE account_id = $1 AND denomination = $2 AND address = 'DEFAULT' AND phase = 'COMMITTED'",
    )
    .bind(req.account_id)
    .bind(&req.denomination)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    let balance = balance.unwrap_or(Decimal::ZERO);

    // The arranged facility published against this account (the credit
    // line's headroom on a repayment account): credit that backs a hold on
    // an account holding no cash. Zero when none was published.
    let facility: Decimal = sqlx::query_scalar(
        "SELECT COALESCE((SELECT amount FROM account_facilities \
         WHERE env_id = $1 AND account_id = $2 AND denomination = $3), 0)",
    )
    .bind(env_id)
    .bind(req.account_id)
    .bind(&req.denomination)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;

    let active: Vec<ActiveHold> = sqlx::query(&format!(
        "SELECT amount FROM holds WHERE account_id = $1 AND denomination = $2 AND {ACTIVE_PREDICATE}"
    ))
    .bind(req.account_id)
    .bind(&req.denomination)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?
    .into_iter()
    .map(|r| ActiveHold { amount: r.get("amount") })
    .collect();

    holds::check_hold_with_facility(balance, facility, &active, req.amount)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    // The expiry is a WINDOW from now, not an absolute instant: the active
    // set is measured on the bank's clock (`ledger.bank_now`), so a caller
    // asking for seven days gets seven business days. Re-base the caller's
    // wall-clock expiry onto the bank's clock here, where the offset is
    // known, so a hold's own window is the same number of days on the bank's
    // calendar as the caller asked for.
    let bank_offset_secs: i64 =
        sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM (ledger.bank_now($1) - now()))::bigint")
            .bind(env_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(err_db)?;
    let expires_at = req
        .expires_at
        .map(|at| at + chrono::Duration::seconds(bank_offset_secs));

    let inserted = sqlx::query(&format!(
        "INSERT INTO holds (env_id, account_id, denomination, amount, reason, external_ref, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {HOLD_COLUMNS}"
    ))
    .bind(env_id)
    .bind(req.account_id)
    .bind(&req.denomination)
    .bind(req.amount)
    .bind(&req.reason)
    .bind(external_ref)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    let hold = row_to_hold(&inserted);

    // Outbox-first: the event lands on the SAME transaction as the row
    // (the posting-path discipline; a hold is money-adjacent state).
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "ledger",
        "bank8:ledger:hold:placed",
        &serde_json::json!({
            "hold_id": hold.id,
            "account_id": hold.account_id,
            "denomination": hold.denomination,
            "amount": hold.amount.to_string(),
            "reason": hold.reason,
        }),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, hold_id = %hold.id, "hold outbox insert failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("outbox insert failed: {e}"),
        )
    })?;

    tx.commit().await.map_err(err_db)?;
    Ok(Json(hold))
}

/// `GET /v1/holds/{id}` - one hold, active or history.
///
/// # Errors
/// `404` when the hold does not exist in this env.
#[utoipa::path(
    get,
    path = "/v1/holds/{id}",
    params(("id" = Uuid, Path, description = "Hold id")),
    responses(
        (status = 200, description = "The hold", body = HoldResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:holds:read"),
        (status = 404, description = "Hold not found"),
    ),
    security(("bank8:ledger:holds:read" = [])),
    tag = "holds",
)]
pub async fn get_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<HoldResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:holds:read"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let row = sqlx::query(&format!("SELECT {HOLD_COLUMNS} FROM holds WHERE id = $1"))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(err_db)?;
    let Some(row) = row else {
        return Err((StatusCode::NOT_FOUND, format!("hold {id} not found")));
    };
    let hold = row_to_hold(&row);
    verify_holder_account_access(&mut conn, &a, hold.account_id).await?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(hold))
}

/// `DELETE /v1/holds/{id}` - release a hold.
///
/// A release records a mandatory reason and is final: a released hold is
/// history and never re-activates (`src/holds.rs::check_release`). The
/// released money returns to availability immediately - the active-set
/// predicate excludes the row on the next query.
///
/// # Errors
/// - `404` when the hold does not exist
/// - `409` when it is already released
/// - `422` when the release reason is missing or blank
#[utoipa::path(
    delete,
    path = "/v1/holds/{id}",
    params(("id" = Uuid, Path, description = "Hold id")),
    request_body = ReleaseHoldRequest,
    responses(
        (status = 200, description = "Hold released", body = HoldResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:holds:write"),
        (status = 404, description = "Hold not found"),
        (status = 409, description = "Hold already released"),
        (status = 422, description = "Release reason missing"),
    ),
    security(("bank8:ledger:holds:write" = [])),
    tag = "holds",
)]
pub async fn release_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ReleaseHoldRequest>,
) -> Result<Json<HoldResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:holds:write"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;
    let current = sqlx::query(&format!(
        "SELECT {HOLD_COLUMNS} FROM holds WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    let Some(current) = current else {
        return Err((StatusCode::NOT_FOUND, format!("hold {id} not found")));
    };
    let hold = row_to_hold(&current);
    verify_holder_account_access(&mut tx, &a, hold.account_id).await?;

    // The pure rules first: already-released and blank-reason both refuse
    // before any write (a release is history; a second one is a defect).
    holds::check_release(
        hold.released_at.is_some(),
        &id.to_string(),
        &req.release_reason,
    )
    .map_err(|e| match e {
        HoldError::AlreadyReleased { .. } => (StatusCode::CONFLICT, e.to_string()),
        HoldError::MissingReleaseReason => (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        other => (StatusCode::UNPROCESSABLE_ENTITY, other.to_string()),
    })?;

    let released = sqlx::query(&format!(
        "UPDATE holds SET released_at = now(), release_reason = $2 WHERE id = $1 \
         AND released_at IS NULL RETURNING {HOLD_COLUMNS}"
    ))
    .bind(id)
    .bind(req.release_reason.trim())
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    let hold = row_to_hold(&released);

    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "ledger",
        "bank8:ledger:hold:released",
        &serde_json::json!({
            "hold_id": hold.id,
            "account_id": hold.account_id,
            "denomination": hold.denomination,
            "amount": hold.amount.to_string(),
            "release_reason": hold.release_reason,
        }),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, hold_id = %hold.id, "release outbox insert failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("outbox insert failed: {e}"),
        )
    })?;

    tx.commit().await.map_err(err_db)?;
    Ok(Json(hold))
}

/// `GET /v1/accounts/{id}/holds` - the holds on one account, newest first.
///
/// `?active_only=true` narrows the list to the set the availability
/// calculation counts (not released, not expired) - the card-authorisation
/// view; the default returns history too, which is what a dispute
/// investigation needs.
///
/// # Errors
/// `404` when the account is not the holder caller's own.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/holds",
    params(
        ("id" = Uuid, Path, description = "Account id"),
        ("active_only" = Option<bool>, Query, description = "Only not-released, not-expired holds"),
    ),
    responses(
        (status = 200, description = "Holds for the account", body = [HoldResponse]),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:holds:read"),
        (status = 404, description = "Account not the holder's own"),
    ),
    security(("bank8:ledger:holds:read" = [])),
    tag = "holds",
)]
pub async fn list_account_holds(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<ListHoldsQuery>,
) -> Result<Json<Vec<HoldResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:holds:read"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, q.target_env_id.as_deref())?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    verify_holder_account_access(&mut conn, &a, id).await?;

    let active_only = q.active_only.unwrap_or(false);
    let sql = if active_only {
        format!(
            "SELECT {HOLD_COLUMNS} FROM holds WHERE account_id = $1 AND {ACTIVE_PREDICATE} \
             ORDER BY created_at DESC"
        )
    } else {
        format!("SELECT {HOLD_COLUMNS} FROM holds WHERE account_id = $1 ORDER BY created_at DESC")
    };
    let rows = sqlx::query(&sql)
        .bind(id)
        .fetch_all(&mut *conn)
        .await
        .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(rows.iter().map(row_to_hold).collect()))
}

/// `GET /v1/accounts/{id}/availability` - the spendable summary.
///
/// What the customer can actually spend: the committed balance at the
/// DEFAULT address less every active hold, floored at zero
/// (`src/holds.rs::available`). This is the number every "can I afford
/// this" decision must use; using the raw balance is how an account gets
/// spent twice.
///
/// # Errors
/// `404` when the account is not the holder caller's own.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/availability",
    params(
        ("id" = Uuid, Path, description = "Account id"),
        ("denomination" = Option<String>, Query, description = "Defaults to the account's denomination"),
    ),
    responses(
        (status = 200, description = "Availability summary", body = AvailabilityResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:holds:read"),
        (status = 404, description = "Account not found or not the holder's own"),
    ),
    security(("bank8:ledger:holds:read" = [])),
    tag = "holds",
)]
pub async fn get_account_availability(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<AvailabilityQuery>,
) -> Result<Json<AvailabilityResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:holds:read"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, q.target_env_id.as_deref())?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    verify_holder_account_access(&mut conn, &a, id).await?;

    let account_denom: Option<String> =
        sqlx::query_scalar("SELECT denomination FROM accounts WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?;
    // The account must exist: availability for a currency an account does
    // not hold is zero, but availability for a NON-EXISTENT account is a
    // 404, not an empty summary.
    let Some(account_denom) = account_denom else {
        return Err((StatusCode::NOT_FOUND, format!("account {id} not found")));
    };
    let denomination = q
        .denomination
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(account_denom);

    let balance: Option<Decimal> = sqlx::query_scalar(
        "SELECT amount FROM balances \
         WHERE account_id = $1 AND denomination = $2 AND address = 'DEFAULT' AND phase = 'COMMITTED'",
    )
    .bind(id)
    .bind(&denomination)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    let balance = balance.unwrap_or(Decimal::ZERO);

    let facility: Decimal = sqlx::query_scalar(
        "SELECT COALESCE((SELECT amount FROM account_facilities \
         WHERE env_id = $1 AND account_id = $2 AND denomination = $3), 0)",
    )
    .bind(env_id)
    .bind(id)
    .bind(&denomination)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    let held: Decimal = sqlx::query_scalar(&format!(
        "SELECT COALESCE(SUM(amount), 0) FROM holds \
         WHERE account_id = $1 AND denomination = $2 AND {ACTIVE_PREDICATE}"
    ))
    .bind(id)
    .bind(&denomination)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .unwrap_or(Decimal::ZERO);

    conn.commit().await.map_err(err_db)?;
    Ok(Json(AvailabilityResponse {
        account_id: id,
        denomination,
        balance,
        facility,
        held,
        available: holds::available_with_facility(
            balance,
            facility,
            &[ActiveHold { amount: held }],
        ),
    }))
}

/// `GET /v1/accounts/{id}/facility` - the arranged facility published against
/// an account, in a currency (defaults to the account's own).
///
/// The figure is the credit engine's: the credit line's headroom on its
/// customer's repayment account. The ledger stores and reports it; it never
/// computes it. Zero when nothing has been published.
///
/// # Errors
/// `404` when the account does not exist in this env.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/facility",
    params(
        ("id" = Uuid, Path, description = "Account id"),
        ("denomination" = Option<String>, Query, description = "Defaults to the account's denomination"),
    ),
    responses(
        (status = 200, description = "The arranged facility", body = FacilityResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:holds:read"),
        (status = 404, description = "Account not found"),
    ),
    security(("bank8:ledger:holds:read" = [])),
    tag = "holds",
)]
pub async fn get_account_facility(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<AvailabilityQuery>,
) -> Result<Json<FacilityResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:holds:read"),
    )
    .await?;
    let env_id = crate::handlers::resolve_request_env(&a, &headers, q.target_env_id.as_deref())?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    verify_holder_account_access(&mut conn, &a, id).await?;
    let account_denom: Option<String> =
        sqlx::query_scalar("SELECT denomination FROM accounts WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?;
    let Some(account_denom) = account_denom else {
        return Err((StatusCode::NOT_FOUND, format!("account {id} not found")));
    };
    let denomination = q
        .denomination
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(account_denom);
    let row = sqlx::query(
        "SELECT amount, source, updated_at FROM account_facilities \
         WHERE env_id = $1 AND account_id = $2 AND denomination = $3",
    )
    .bind(env_id)
    .bind(id)
    .bind(&denomination)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    let (amount, source, updated_at) = match row {
        Some(r) => (
            r.get::<Decimal, _>("amount"),
            r.get::<String, _>("source"),
            r.get::<chrono::DateTime<chrono::Utc>, _>("updated_at"),
        ),
        None => (Decimal::ZERO, String::new(), chrono::Utc::now()),
    };
    Ok(Json(FacilityResponse {
        account_id: id,
        denomination,
        amount,
        source,
        updated_at,
    }))
}

/// `PUT /v1/accounts/{id}/facility` - publish the arranged facility the credit
/// engine has decided for an account.
///
/// The figure is `limit - drawn` for the credit line whose repayment account
/// this is: the headroom a hold may reserve beyond the account's own balance.
/// A zero amount withdraws the facility. The write is recorded on the same
/// transaction as a `bank8:ledger:facility:published` outbox row.
///
/// # Errors
/// - `404` when the account does not exist in this env
/// - `422` when the amount is negative
#[utoipa::path(
    put,
    path = "/v1/accounts/{id}/facility",
    request_body = PutFacilityRequest,
    params(("id" = Uuid, Path, description = "Account id")),
    responses(
        (status = 200, description = "The published facility", body = FacilityResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:ledger:facility:write"),
        (status = 404, description = "Account not found"),
        (status = 422, description = "The amount is negative"),
    ),
    security(("bank8:ledger:facility:write" = [])),
    tag = "holds",
)]
pub async fn put_account_facility(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<PutFacilityRequest>,
) -> Result<Json<FacilityResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:facility:write"),
    )
    .await?;
    if req.amount < Decimal::ZERO {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("a facility cannot be negative, got {}", req.amount),
        ));
    }
    let env_id = crate::handlers::resolve_request_env(&a, &headers, None)?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;
    verify_holder_account_access(&mut tx, &a, id).await?;
    // Lock the account row so a facility publication serialises against a
    // hold placement on the same account.
    let account_denom: Option<String> =
        sqlx::query_scalar("SELECT denomination FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?;
    let Some(account_denom) = account_denom else {
        return Err((StatusCode::NOT_FOUND, format!("account {id} not found")));
    };
    let denomination = req
        .denomination
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(account_denom);
    // Which caller published it: the workload identity when the caller is a
    // service, else the caller's subject.
    let source = a
        .workload
        .as_ref()
        .map(|w| w.workload.clone())
        .unwrap_or_else(|| a.claims.sub.clone());
    let row = sqlx::query(
        r#"INSERT INTO account_facilities (env_id, account_id, denomination, amount, source)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (env_id, account_id, denomination)
           DO UPDATE SET amount = EXCLUDED.amount, source = EXCLUDED.source, updated_at = now()
           RETURNING amount, source, updated_at"#,
    )
    .bind(env_id)
    .bind(id)
    .bind(&denomination)
    .bind(req.amount)
    .bind(&source)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    let amount: Decimal = row.get("amount");
    let source: String = row.get("source");
    let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "ledger",
        "bank8:ledger:facility:published",
        &serde_json::json!({
            "account_id": id,
            "denomination": denomination,
            "amount": amount.to_string(),
            "source": source,
        }),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, account_id = %id, "facility outbox insert failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("outbox insert failed: {e}"),
        )
    })?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(FacilityResponse {
        account_id: id,
        denomination,
        amount,
        source,
        updated_at,
    }))
}
