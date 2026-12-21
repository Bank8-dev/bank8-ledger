// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Funding places HTTP surface (DESIGN.md "Funding places").
//!
//! `GET /v1/accounts/{id}/funding-places` answers the accounts the customer
//! owns that could fund this account short, with each place's available
//! amount, its effective deposit rate and when that rate was confirmed. The
//! rules and the ordering are `crate::funding_places`'s; this module is the
//! request path: authenticate, gate, read, rank, answer.
//!
//! The ORDER is the caller's: `?order=least_yield_first` or
//! `most_yield_first`. A caller that names no order gets the places in the
//! account's own order, with no ranking implied - the ledger never chooses a
//! product's policy.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use rust_decimal::Decimal;
use serde::Deserialize;
use sqlx::Row;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth;
use crate::funding_places::{self, FundingOrder, FundingPlace};
use crate::handlers::{err_db, set_tenant_context_ext, AppState};

/// How long a rate is treated as current when the caller names no window.
const DEFAULT_RATE_MAX_AGE_HOURS: i64 = 24 * 30;

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct FundingPlacesQuery {
    /// `least_yield_first` or `most_yield_first`. Omitted means the caller
    /// does not rank by yield and gets the places in the account order.
    #[serde(default)]
    pub order: Option<String>,
    /// How old a confirmed rate may be, in hours, before the place is left
    /// out as unknown.
    #[serde(default)]
    pub max_rate_age_hours: Option<i64>,
    /// A shortfall to plan for. When present the answer also carries the
    /// legs that cover it, in the requested order (each place giving at most
    /// what it holds).
    #[serde(default)]
    pub shortfall: Option<Decimal>,
    /// Whether the account being funded may itself be a source (a repayment
    /// of its own line): the repayment account is one of the customer's
    /// places. Default false: a top-up of an account does not draw from it.
    #[serde(default)]
    pub include_target: bool,
    /// The tenant this read is for (platform tenancy contract).
    #[serde(default)]
    pub target_env_id: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ParkPlanQuery {
    /// The buffer to leave in the account. Anything above it is idle money
    /// and is what would be parked. Omitted means park everything.
    #[serde(default)]
    pub keep: Option<Decimal>,
    /// How old a confirmed rate may be, in hours, before a place is left out
    /// as unknown.
    #[serde(default)]
    pub max_rate_age_hours: Option<i64>,
}

/// One place, as the API returns it.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct FundingPlaceResponse {
    pub account_id: Uuid,
    pub denomination: String,
    /// What the place can give now: balance less active holds, floored at
    /// zero.
    pub available: Decimal,
    /// The effective annual rate the place earns, as a decimal fraction.
    /// Absent when the place earns no rate at all.
    pub rate: Option<Decimal>,
    /// When that rate was last confirmed.
    pub rate_confirmed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Whether the place may be drawn at a moment's notice.
    pub withdrawable: bool,
}

/// One leg of a planned top-up: how much to move out of one place.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct FundingLegResponse {
    pub account_id: Uuid,
    pub amount: Decimal,
}

/// The funding-places answer.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct FundingPlacesResponse {
    /// The account the shortfall is on.
    pub account_id: Uuid,
    pub denomination: String,
    /// The order applied, when the caller asked for one.
    pub order: Option<String>,
    pub places: Vec<FundingPlaceResponse>,
    /// The legs that cover the requested shortfall, when one was asked for.
    pub legs: Vec<FundingLegResponse>,
    /// What the legs move in total. A total below the shortfall means the
    /// places cannot cover it.
    pub total: Decimal,
}

/// Load the customer's own active accounts as funding places: each with what
/// it can give now (balance less active holds), its effective deposit rate,
/// when that rate was confirmed, and whether it is withdrawable.
///
/// Shared by both directions of the yield rule: a top-up reads the places to
/// FIND money (the caller asks for the lowest yield first), and a park reads
/// them to PLACE idle money (the best yield first). The eligibility and the
/// order are the pure rules' - this is only the read.
async fn load_places(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    customer_id: Uuid,
) -> Result<Vec<FundingPlace>, (StatusCode, String)> {
    // The customer's own active accounts, with what each can give and what it
    // earns. A term deposit carries no withdrawal module (the ledger already
    // models that as its product type) so it is reported as not withdrawable
    // rather than filtered out here: the pure rule decides eligibility.
    let rows = sqlx::query(
        r#"SELECT a.id, a.denomination, a.product_type, a.product_id,
                  COALESCE(b.amount, 0) AS balance
             FROM accounts a
             LEFT JOIN balances b
                    ON b.account_id = a.id
                   AND b.denomination = a.denomination
                   AND b.address = 'DEFAULT'
                   AND b.phase = 'COMMITTED'
            WHERE a.env_id = $1
              AND a.customer_id = $2
              AND a.account_type = 'customer'
              AND a.status = 'active'
              AND a.deleted_at IS NULL
            ORDER BY a.created_at"#,
    )
    .bind(env_id)
    .bind(customer_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let mut places: Vec<FundingPlace> = Vec::new();
    for row in &rows {
        let account_id: Uuid = row.get("id");
        let place_denom: String = row.get("denomination");
        let product_type: Option<String> = row.get("product_type");
        let product_id: Option<Uuid> = row.get("product_id");
        let balance: Decimal = row.get("balance");

        // Active holds on this account, in this denomination, on the bank's
        // clock - the same active set the availability calculation counts.
        let held: Decimal = sqlx::query_scalar(
            "SELECT COALESCE(SUM(amount), 0) FROM holds \
              WHERE account_id = $1 AND denomination = $2 \
                AND released_at IS NULL \
                AND (expires_at IS NULL OR expires_at > ledger.bank_now(env_id))",
        )
        .bind(account_id)
        .bind(&place_denom)
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;

        // The rate is the ledger's own: the same effective_deposit_rate the
        // accrual applies.
        let (rate, rate_confirmed_at) = match product_id {
            None => (None, None),
            Some(pid) => {
                let product: Option<(
                    serde_json::Value,
                    serde_json::Value,
                    Option<chrono::DateTime<chrono::Utc>>,
                )> = sqlx::query_as(
                    "SELECT parameters, modules, rate_confirmed_at FROM products \
                          WHERE id = $1 AND env_id = $2",
                )
                .bind(pid)
                .bind(env_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(err_db)?;
                match product {
                    None => (None, None),
                    Some((params, modules_val, confirmed_at)) => {
                        let modules: Vec<String> = modules_val
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let ctx = crate::modules::ModuleContext {
                            product_parameters: &params,
                            modules: &modules,
                            instance_params: &serde_json::Value::Object(serde_json::Map::new()),
                        };
                        (
                            crate::modules::effective_deposit_rate(&ctx, balance),
                            confirmed_at,
                        )
                    }
                }
            }
        };
        // A term deposit is locked until maturity: the generic rule for a
        // product that cannot be withdrawn at a moment's notice.
        let withdrawable = !matches!(product_type.as_deref(), Some("time_deposit"));
        let available =
            crate::holds::available(balance, &[crate::holds::ActiveHold { amount: held }]);
        places.push(FundingPlace {
            account_id,
            denomination: place_denom,
            available,
            rate,
            rate_confirmed_at,
            withdrawable,
        });
    }
    Ok(places)
}

/// The parking plan for one account: what stays and where the excess goes.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct ParkPlanResponse {
    /// The account the idle money sits in.
    pub account_id: Uuid,
    pub denomination: String,
    /// The best-yielding place the excess is parked in, when there is one.
    pub destination_account_id: Option<Uuid>,
    /// The buffer left in the account.
    pub keep: Decimal,
    /// How much is moved to the destination.
    pub amount: Decimal,
    /// The place's effective rate, when a destination was chosen.
    pub destination_rate: Option<Decimal>,
    /// The place's rate confirmation time.
    pub destination_rate_confirmed_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `GET /v1/accounts/{id}/park-plan` - where idle money would be parked, best
/// yield first.
///
/// A read only: the plan is the pure `funding_places::rank_parking` /
/// `plan_parking` applied to the customer's own places. `?keep=` is the buffer
/// the caller wants left in the account; anything above it is idle money. The
/// ledger never chooses the buffer or the order.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/park-plan",
    params(
        ("id" = Uuid, Path, description = "Account ID"),
        ("keep" = Option<Decimal>, Query, description = "The buffer to leave in the account"),
    ),
    responses(
        (status = 200, description = "The parking plan", body = ParkPlanResponse),
        (status = 404, description = "Account not found"),
        (status = 403, description = "Missing bank8:ledger:balances:read scope"),
    ),
    security(("bank8:ledger:balances:read" = [])),
    tag = "ledger",
)]
pub async fn get_park_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<ParkPlanQuery>,
) -> Result<Json<ParkPlanResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:balances:read"),
    )
    .await?;
    let max_age = Duration::hours(
        q.max_rate_age_hours
            .unwrap_or(DEFAULT_RATE_MAX_AGE_HOURS)
            .max(0),
    );
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, a.env_id(), &a)
        .await
        .map_err(err_db)?;
    let target: Option<(Option<Uuid>, String, String)> = sqlx::query_as(
        "SELECT customer_id, denomination, account_type FROM accounts \
          WHERE id = $1 AND env_id = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    let Some((target_customer, denomination, account_type)) = target else {
        return Err((StatusCode::NOT_FOUND, "account not found".into()));
    };
    if crate::auth::is_customer_holder(&a) {
        let caller_customer =
            crate::handlers::accounts::resolve_caller_customer_id(&mut conn, &a).await;
        if caller_customer.is_none() || caller_customer != target_customer {
            return Err((StatusCode::NOT_FOUND, "account not found".into()));
        }
    }
    let Some(customer_id) = target_customer else {
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(ParkPlanResponse {
            account_id: id,
            denomination,
            destination_account_id: None,
            keep: Decimal::ZERO,
            amount: Decimal::ZERO,
            destination_rate: None,
            destination_rate_confirmed_at: None,
        }));
    };
    let places = if account_type == "customer" {
        load_places(&mut conn, a.env_id(), customer_id).await?
    } else {
        Vec::new()
    };
    // The account's own available balance: the excess above the buffer is
    // what is idle.
    let own = places.iter().find(|p| p.account_id == id);
    let available = own.map(|p| p.available).unwrap_or(Decimal::ZERO);
    let now = Utc::now();
    let ranked = funding_places::rank_parking(&places, id, &denomination, max_age, now);
    let keep = q.keep.unwrap_or(Decimal::ZERO).max(Decimal::ZERO);
    let leg = funding_places::plan_parking(&ranked, available, keep);
    conn.commit().await.map_err(err_db)?;
    let dest = leg
        .as_ref()
        .and_then(|l| ranked.iter().find(|p| p.account_id == l.account_id));
    Ok(Json(ParkPlanResponse {
        account_id: id,
        denomination,
        destination_account_id: leg.as_ref().map(|l| l.account_id),
        keep: leg.as_ref().map(|l| l.keep).unwrap_or(keep),
        amount: leg.as_ref().map(|l| l.amount).unwrap_or(Decimal::ZERO),
        destination_rate: dest.and_then(|p| p.rate),
        destination_rate_confirmed_at: dest.and_then(|p| p.rate_confirmed_at),
    }))
}

/// `POST /v1/accounts/{id}/park` - move idle money to the best-yielding place.
///
/// One leg, posted through the ordinary posting engine as a WITHDRAWAL from
/// the account to the best-yielding eligible place (the same engine a top-up
/// and a repayment use, so idempotency, double-entry and the account modules
/// all apply). `?keep=` is the buffer to leave behind; the excess is parked.
/// The caller holds the posting scope: a park is a posting like any other.
#[utoipa::path(
    post,
    path = "/v1/accounts/{id}/park",
    params(("id" = Uuid, Path, description = "Account ID")),
    responses(
        (status = 200, description = "The parked amount and the posting, when one was made", body = ParkResponse),
        (status = 404, description = "Account not found"),
        (status = 403, description = "Missing bank8:ledger:postings:write scope"),
    ),
    security(("bank8:ledger:postings:write" = [])),
    tag = "ledger",
)]
pub async fn park(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<ParkPlanQuery>,
) -> Result<Json<ParkResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:postings:write"),
    )
    .await?;
    let max_age = Duration::hours(
        q.max_rate_age_hours
            .unwrap_or(DEFAULT_RATE_MAX_AGE_HOURS)
            .max(0),
    );
    let keep = q.keep.unwrap_or(Decimal::ZERO).max(Decimal::ZERO);
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, a.env_id(), &a)
        .await
        .map_err(err_db)?;
    let target: Option<(Option<Uuid>, String, String)> = sqlx::query_as(
        "SELECT customer_id, denomination, account_type FROM accounts \
          WHERE id = $1 AND env_id = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    let Some((target_customer, denomination, account_type)) = target else {
        return Err((StatusCode::NOT_FOUND, "account not found".into()));
    };
    if account_type != "customer" {
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(ParkResponse {
            account_id: id,
            denom: denomination,
            parked: Decimal::ZERO,
            destination_account_id: None,
            posting_id: None,
        }));
    }
    let Some(customer_id) = target_customer else {
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(ParkResponse {
            account_id: id,
            denom: denomination,
            parked: Decimal::ZERO,
            destination_account_id: None,
            posting_id: None,
        }));
    };
    let places = load_places(&mut conn, a.env_id(), customer_id).await?;
    conn.commit().await.map_err(err_db)?;
    let available = places
        .iter()
        .find(|p| p.account_id == id)
        .map(|p| p.available)
        .unwrap_or(Decimal::ZERO);
    let now = Utc::now();
    let ranked = funding_places::rank_parking(&places, id, &denomination, max_age, now);
    let Some(leg) = funding_places::plan_parking(&ranked, available, keep) else {
        return Ok(Json(ParkResponse {
            account_id: id,
            denom: denomination,
            parked: Decimal::ZERO,
            destination_account_id: None,
            posting_id: None,
        }));
    };
    // One WITHDRAWAL leg: the account pays the best-yielding place. The
    // idempotency key is per (account, destination, day) so a retry of the
    // same day's park finds the batch already made.
    let req = crate::handlers::postings::CreatePostingRequest {
        batch_id: format!("park-{id}"),
        idempotency_key: Some(format!(
            "park:{id}:{}:{}",
            leg.account_id,
            Utc::now().format("%Y-%m-%d")
        )),
        dry_run: false,
        instructions: vec![crate::handlers::postings::PostingInstruction {
            instruction_type: "WITHDRAWAL".into(),
            debit_account: id,
            credit_account: leg.account_id,
            debit_address: "DEFAULT".into(),
            credit_address: "DEFAULT".into(),
            amount: leg.amount.to_string(),
            denomination: denomination.clone(),
            value_timestamp: None,
            description: Some("idle money parked at the best yield".into()),
        }],
    };
    let posted =
        crate::handlers::postings::create_posting(State(state), headers, Json(req)).await?;
    Ok(Json(ParkResponse {
        account_id: id,
        denom: denomination,
        parked: leg.amount,
        destination_account_id: Some(leg.account_id),
        posting_id: Some(posted.0.id),
    }))
}

/// The park answer: what was parked, where, and the posting that moved it.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct ParkResponse {
    pub account_id: Uuid,
    pub denom: String,
    /// How much was moved (zero when there was nothing idle to park).
    pub parked: Decimal,
    pub destination_account_id: Option<Uuid>,
    pub posting_id: Option<Uuid>,
}

/// `GET /v1/accounts/{id}/funding-places` - the customer's own accounts that
/// could fund this account short.
///
/// Holder-scoped like the other account reads: a customer sees only their
/// own places. Service callers (the card switch) name the customer through
/// the account, and never learn another customer's accounts.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/funding-places",
    params(
        ("id" = Uuid, Path, description = "The account to fund"),
        FundingPlacesQuery,
    ),
    responses(
        (status = 200, description = "The customer's funding places", body = FundingPlacesResponse),
        (status = 403, description = "Missing bank8:ledger:balances:read scope"),
        (status = 404, description = "Account not found or not the caller's own"),
        (status = 422, description = "Unknown funding order"),
    ),
    security(("bank8:ledger:balances:read" = [])),
    tag = "ledger",
)]
pub async fn get_funding_places(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<FundingPlacesQuery>,
) -> Result<Json<FundingPlacesResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:ledger:balances:read"),
    )
    .await?;

    // The order is checked before anything is read: an unknown word is
    // refused, never silently one of the two.
    let order = match q.order.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(FundingOrder::parse(raw).ok_or((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "unknown funding order '{raw}'; expected least_yield_first or most_yield_first"
            ),
        ))?),
        None => None,
    };
    let max_age = Duration::hours(
        q.max_rate_age_hours
            .unwrap_or(DEFAULT_RATE_MAX_AGE_HOURS)
            .max(0),
    );

    let env_id = crate::handlers::resolve_request_env(&a, &headers, q.target_env_id.as_deref())?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // The account names its owner and denomination; a holder caller may only
    // ask about their own account.
    let target: Option<(Option<Uuid>, String, String)> = sqlx::query_as(
        "SELECT customer_id, denomination, account_type FROM accounts \
          WHERE id = $1 AND env_id = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(env_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    let Some((target_customer, denomination, account_type)) = target else {
        return Err((StatusCode::NOT_FOUND, "account not found".into()));
    };
    if crate::auth::is_customer_holder(&a) {
        let caller_customer =
            crate::handlers::accounts::resolve_caller_customer_id(&mut conn, &a).await;
        if caller_customer.is_none() || caller_customer != target_customer {
            return Err((StatusCode::NOT_FOUND, "account not found".into()));
        }
    }
    // Only a customer account has funding places: the bank's own accounts are
    // counterparty plumbing.
    if account_type != "customer" {
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(FundingPlacesResponse {
            account_id: id,
            denomination,
            order: order.map(|o| o.as_str().to_string()),
            places: Vec::new(),
            legs: Vec::new(),
            total: Decimal::ZERO,
        }));
    }
    let Some(customer_id) = target_customer else {
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(FundingPlacesResponse {
            account_id: id,
            denomination,
            order: order.map(|o| o.as_str().to_string()),
            places: Vec::new(),
            legs: Vec::new(),
            total: Decimal::ZERO,
        }));
    };

    let places = load_places(&mut conn, env_id, customer_id).await?;
    let now = Utc::now();
    conn.commit().await.map_err(err_db)?;

    let ranked: Vec<FundingPlace> = if q.include_target {
        // A repayment: the account being repaid from IS a source, so the
        // target exclusion is off and the order still applies.
        match order {
            Some(o) => funding_places::rank_repayment(&places, &denomination, o, max_age, now),
            None => places
                .into_iter()
                .filter(|p| {
                    funding_places::repayment_eligibility(p, &denomination, max_age, now).is_ok()
                })
                .collect(),
        }
    } else {
        match order {
            Some(o) => funding_places::rank(&places, id, &denomination, o, max_age, now),
            // No order asked: the places as read, with the ineligible left out.
            None => places
                .into_iter()
                .filter(|p| funding_places::eligibility(p, id, &denomination, max_age, now).is_ok())
                .collect(),
        }
    };

    let legs = match q.shortfall {
        Some(shortfall) => funding_places::plan(&ranked, shortfall),
        None => Vec::new(),
    };
    let total = funding_places::plan_total(&legs);

    Ok(Json(FundingPlacesResponse {
        account_id: id,
        denomination,
        order: order.map(|o| o.as_str().to_string()),
        places: ranked
            .into_iter()
            .map(|p| FundingPlaceResponse {
                account_id: p.account_id,
                denomination: p.denomination,
                available: p.available,
                rate: p.rate,
                rate_confirmed_at: p.rate_confirmed_at,
                withdrawable: p.withdrawable,
            })
            .collect(),
        legs: legs
            .into_iter()
            .map(|l| FundingLegResponse {
                account_id: l.account_id,
                amount: l.amount,
            })
            .collect(),
        total,
    }))
}
