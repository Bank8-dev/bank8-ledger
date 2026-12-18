// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Money moves by yield, the parking direction (BRD-18, DESIGN.md "Funding
//! places").
//!
//! One rule, two directions: a repayment is taken from where the money earns
//! the least (the lending sweep), and idle money is parked where it earns the
//! most. The pure rules are `funding_places`'s; these tests pin the parking
//! direction and the two routes that expose it.

use bank8_ledger_server::funding_places as fp;
use chrono::{Duration, Utc};
use rust_decimal::prelude::FromPrimitive;
use rust_decimal::Decimal;
use uuid::Uuid;

fn d(v: i64) -> Decimal {
    Decimal::from(v)
}

fn place(id: u128, available: i64, rate: Option<Decimal>, withdrawable: bool) -> fp::FundingPlace {
    fp::FundingPlace {
        account_id: Uuid::from_u128(id),
        denomination: "CAD".into(),
        available: d(available),
        rate,
        rate_confirmed_at: rate.map(|_| Utc::now()),
        withdrawable,
    }
}

#[test]
fn idle_money_is_parked_at_the_best_yield_first() {
    // The mirror of a repayment: the best rate is chosen first, never the
    // cheapest.
    let places = vec![
        place(2, 100, Some(Decimal::from_f64(0.01).unwrap()), true),
        place(3, 100, Some(Decimal::from_f64(0.04).unwrap()), true),
        place(4, 100, Some(Decimal::from_f64(0.025).unwrap()), true),
    ];
    let ranked = fp::rank_parking(
        &places,
        Uuid::from_u128(1),
        "CAD",
        Duration::hours(24),
        Utc::now(),
    );
    assert_eq!(
        ranked.iter().map(|p| p.account_id).collect::<Vec<_>>(),
        vec![Uuid::from_u128(3), Uuid::from_u128(4), Uuid::from_u128(2)]
    );
}

#[test]
fn parking_never_targets_the_account_itself_or_a_locked_place() {
    let places = vec![
        place(1, 100, Some(Decimal::from_f64(0.05).unwrap()), true),
        place(3, 100, Some(Decimal::from_f64(0.30).unwrap()), false),
        place(4, 50, Some(Decimal::from_f64(0.02).unwrap()), true),
    ];
    let ranked = fp::rank_parking(
        &places,
        Uuid::from_u128(1),
        "CAD",
        Duration::hours(24),
        Utc::now(),
    );
    assert_eq!(
        ranked.iter().map(|p| p.account_id).collect::<Vec<_>>(),
        vec![Uuid::from_u128(4)]
    );
}

#[test]
fn the_excess_above_the_buffer_is_parked() {
    let places = vec![place(2, 500, Some(Decimal::from_f64(0.04).unwrap()), true)];
    let ranked = fp::rank_parking(
        &places,
        Uuid::from_u128(1),
        "CAD",
        Duration::hours(24),
        Utc::now(),
    );
    // 100 in the account, keep 25 -> park 75 in the best place.
    let leg = fp::plan_parking(&ranked, d(100), d(25)).expect("a parking leg");
    assert_eq!(leg.account_id, Uuid::from_u128(2));
    assert_eq!(leg.amount, d(75));
    assert_eq!(leg.keep, d(25));
    // Nothing above the buffer: nothing to park.
    assert!(fp::plan_parking(&ranked, d(25), d(25)).is_none());
    // No eligible place: nothing to park.
    assert!(fp::plan_parking(&[], d(100), d(25)).is_none());
}

#[test]
fn the_park_routes_are_registered_and_use_the_posting_engine() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers/funding_places.rs"),
    )
    .expect("funding_places handler");
    assert!(
        src.contains("pub async fn get_park_plan("),
        "the park-plan read route exists"
    );
    assert!(src.contains("pub async fn park("), "the park route exists");
    assert!(
        src.contains("create_posting("),
        "the park move posts through the ordinary posting engine, never a bespoke balance write"
    );
    assert!(
        src.contains("WITHDRAWAL"),
        "the park leg is a WITHDRAWAL from the account to the place"
    );
    let server = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/server.rs"),
    )
    .expect("server.rs");
    assert!(server.contains("/v1/accounts/{id}/park-plan"));
    assert!(server.contains("/v1/accounts/{id}/park"));
}

#[test]
fn the_park_plan_reads_the_best_rate_and_reports_it() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers/funding_places.rs"),
    )
    .expect("funding_places handler");
    assert!(
        src.contains("rank_parking("),
        "the plan ranks the places best-yield first"
    );
    assert!(
        src.contains("plan_parking("),
        "the plan is the pure excess-over-buffer rule"
    );
    assert!(
        src.contains("destination_rate"),
        "the answer names the destination's effective rate"
    );
}
