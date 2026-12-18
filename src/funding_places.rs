// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Funding places - which of a customer's own accounts can fund a shortfall,
//! and in what order (DESIGN.md "Funding places").
//!
//! A debit authorization may find the spending account short of the amount.
//! The customer's own money elsewhere is the natural source, and this module
//! is the generic arithmetic of finding it: what counts as a place, what may
//! be drawn at a moment's notice, and how the places are ordered.
//!
//! The ORDERING STRATEGY is the caller's policy, never this module's: a
//! product asks for `least_yield_first` or `most_yield_first` and gets the
//! places in that order. Whether a product funds shortfalls at all, and with
//! which strategy and which rate age, is declared by the caller (a card
//! product's configuration) - the ledger only answers the facts.
//!
//! The rules live here so they can be asserted without a database.

use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use uuid::Uuid;

/// One of the customer's own accounts, as a candidate source of funds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingPlace {
    pub account_id: Uuid,
    pub denomination: String,
    /// What the account can actually give: balance less active holds,
    /// floored at zero - the same figure availability reports.
    pub available: Decimal,
    /// The effective annual rate the account earns, and when that rate was
    /// last confirmed. `None` means the account earns no rate at all (not a
    /// rate of zero).
    pub rate: Option<Decimal>,
    pub rate_confirmed_at: Option<DateTime<Utc>>,
    /// Whether the account may be drawn at a moment's notice. A term deposit
    /// cannot be withdrawn before maturity, whatever its rate.
    pub withdrawable: bool,
}

/// How the caller wants the eligible places ordered.
///
/// The ledger does not decide the order; it applies the one asked for. The
/// two strategies are the treasury directions of one rule: take from where
/// the money earns least, or from where it earns most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FundingOrder {
    /// Cheapest first: the place earning the lowest rate pays the most.
    LeastYieldFirst,
    /// Dearest first: the place earning the highest rate pays the most.
    MostYieldFirst,
}

impl FundingOrder {
    /// Parse the wire spelling. `None` for anything else: an unknown order is
    /// never silently one of the two.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "least_yield_first" => Some(Self::LeastYieldFirst),
            "most_yield_first" => Some(Self::MostYieldFirst),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeastYieldFirst => "least_yield_first",
            Self::MostYieldFirst => "most_yield_first",
        }
    }
}

/// Why a place was left out, or `None` when it is eligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligible {
    /// It is the account being funded: moving money from an account to itself
    /// moves nothing.
    Target,
    /// It does not hold the requested denomination.
    Denomination,
    /// It holds nothing spendable.
    Empty,
    /// It cannot be withdrawn (a term deposit before maturity).
    Locked,
    /// Its rate was never confirmed, or was confirmed longer ago than the
    /// caller's window allows. An unknown rate is not a cheap rate.
    RateUnknown,
}

/// Whether a place may fund a shortfall of this denomination, and why not.
///
/// `max_rate_age` is the caller's policy: a rate older than this is unknown
/// rather than cheap, the same posture the ledger's other rate consumers take.
pub fn eligibility(
    place: &FundingPlace,
    target_account: Uuid,
    denomination: &str,
    max_rate_age: Duration,
    now: DateTime<Utc>,
) -> Result<(), Ineligible> {
    if place.account_id == target_account {
        return Err(Ineligible::Target);
    }
    if !place.denomination.eq_ignore_ascii_case(denomination) {
        return Err(Ineligible::Denomination);
    }
    if place.available <= Decimal::ZERO {
        return Err(Ineligible::Empty);
    }
    if !place.withdrawable {
        return Err(Ineligible::Locked);
    }
    match (place.rate, place.rate_confirmed_at) {
        (Some(_), Some(confirmed)) if now.signed_duration_since(confirmed) <= max_rate_age => {
            Ok(())
        }
        _ => Err(Ineligible::RateUnknown),
    }
}

/// The places that may fund a shortfall, in the requested order.
///
/// A place that is not eligible is left out rather than ranked last: an
/// unknown rate, a locked deposit and the target account itself are not
/// sources at all. Ties keep the input order, so the answer is deterministic.
pub fn rank(
    places: &[FundingPlace],
    target_account: Uuid,
    denomination: &str,
    order: FundingOrder,
    max_rate_age: Duration,
    now: DateTime<Utc>,
) -> Vec<FundingPlace> {
    let mut eligible: Vec<FundingPlace> = places
        .iter()
        .filter(|p| eligibility(p, target_account, denomination, max_rate_age, now).is_ok())
        .cloned()
        .collect();
    // `sort_by_key` is stable: equal rates keep the caller's order.
    match order {
        FundingOrder::LeastYieldFirst => eligible.sort_by_key(|p| p.rate.unwrap_or(Decimal::ZERO)),
        FundingOrder::MostYieldFirst => {
            eligible.sort_by_key(|p| std::cmp::Reverse(p.rate.unwrap_or(Decimal::ZERO)))
        }
    }
    eligible
}

/// One leg of a top-up: how much to move out of one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopUpLeg {
    pub account_id: Uuid,
    pub amount: Decimal,
}

/// Plan the top-up of a shortfall from the ranked places.
///
/// Each place gives at most what it holds; the plan stops once the shortfall
/// is covered. A shortfall of zero or less needs no legs, and a set of places
/// that cannot cover the shortfall produces whatever they can - the caller
/// decides whether the total is enough, never this function.
pub fn plan(ranked: &[FundingPlace], shortfall: Decimal) -> Vec<TopUpLeg> {
    let mut remaining = shortfall;
    let mut legs = Vec::new();
    for place in ranked {
        if remaining <= Decimal::ZERO {
            break;
        }
        let take = place.available.min(remaining);
        if take > Decimal::ZERO {
            legs.push(TopUpLeg {
                account_id: place.account_id,
                amount: take,
            });
            remaining -= take;
        }
    }
    legs
}

/// The total a plan moves.
pub fn plan_total(legs: &[TopUpLeg]) -> Decimal {
    legs.iter().map(|l| l.amount).sum()
}

/// Whether a place may be a REPAYMENT source of the target account.
///
/// Same rules as [`eligibility`], except that the target account itself IS a
/// source: a repayment moves the customer's money from their own places into
/// the line's funding account, and the account they chose to be repaid from
/// is one of them. The rate and withdrawability rules are unchanged.
pub fn repayment_eligibility(
    place: &FundingPlace,
    denomination: &str,
    max_rate_age: Duration,
    now: DateTime<Utc>,
) -> Result<(), Ineligible> {
    if !place.denomination.eq_ignore_ascii_case(denomination) {
        return Err(Ineligible::Denomination);
    }
    if place.available <= Decimal::ZERO {
        return Err(Ineligible::Empty);
    }
    if !place.withdrawable {
        return Err(Ineligible::Locked);
    }
    match (place.rate, place.rate_confirmed_at) {
        (Some(_), Some(confirmed)) if now.signed_duration_since(confirmed) <= max_rate_age => {
            Ok(())
        }
        _ => Err(Ineligible::RateUnknown),
    }
}

/// The repayment places, in the requested order (least yield first means the
/// money that earns least pays first).
pub fn rank_repayment(
    places: &[FundingPlace],
    denomination: &str,
    order: FundingOrder,
    max_rate_age: Duration,
    now: DateTime<Utc>,
) -> Vec<FundingPlace> {
    let mut eligible: Vec<FundingPlace> = places
        .iter()
        .filter(|p| repayment_eligibility(p, denomination, max_rate_age, now).is_ok())
        .cloned()
        .collect();
    match order {
        FundingOrder::LeastYieldFirst => eligible.sort_by_key(|p| p.rate.unwrap_or(Decimal::ZERO)),
        FundingOrder::MostYieldFirst => {
            eligible.sort_by_key(|p| std::cmp::Reverse(p.rate.unwrap_or(Decimal::ZERO)))
        }
    }
    eligible
}

/// One leg of a PARKING move: what to keep in the target account and what to
/// move to the best-yielding place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkLeg {
    /// The account the money is moved to (the best-yielding eligible place).
    pub account_id: Uuid,
    /// How much the target keeps (a buffer, or zero when the target keeps none).
    pub keep: Decimal,
    /// How much is moved out of the target into the place.
    pub amount: Decimal,
}

/// The places that may receive parked money, best yield first.
///
/// The SAME eligibility as a top-up (a term deposit cannot be drawn at a
/// moment's notice, an unknown rate is not a good rate, the same denomination
/// and a positive balance), but the parking direction wants the BEST rate
/// first - the exact mirror of `rank_repayment`, which wants the least first.
/// The target account itself is never a place to park into.
pub fn rank_parking(
    places: &[FundingPlace],
    target_account: Uuid,
    denomination: &str,
    max_rate_age: Duration,
    now: DateTime<Utc>,
) -> Vec<FundingPlace> {
    let mut eligible: Vec<FundingPlace> = places
        .iter()
        .filter(|p| eligibility(p, target_account, denomination, max_rate_age, now).is_ok())
        .cloned()
        .collect();
    // Best yield first: the money sits where it earns the most.
    eligible.sort_by_key(|p| std::cmp::Reverse(p.rate.unwrap_or(Decimal::ZERO)));
    eligible
}

/// Plan a parking move: what the target should keep and where the excess goes.
///
/// `keep` is the buffer the caller wants left in the target account; anything
/// above it is idle money. The excess is parked in the best-yielding eligible
/// place, one leg to the first place that can take it all (the best rate gets
/// the money). No eligible place, or an excess of zero, means no leg: the
/// caller decides, never this function.
pub fn plan_parking(ranked: &[FundingPlace], available: Decimal, keep: Decimal) -> Option<ParkLeg> {
    let excess = available - keep;
    if excess <= Decimal::ZERO {
        return None;
    }
    let best = ranked.first()?;
    Some(ParkLeg {
        account_id: best.account_id,
        keep: keep.max(Decimal::ZERO),
        amount: excess,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_decimal::prelude::FromPrimitive;

    fn d(v: i64) -> Decimal {
        Decimal::from(v)
    }

    fn rate(v: f64) -> Option<Decimal> {
        Decimal::from_f64(v)
    }

    fn place(id: u128, available: i64, r: Option<Decimal>, locked: bool) -> FundingPlace {
        FundingPlace {
            account_id: Uuid::from_u128(id),
            denomination: "CAD".into(),
            available: d(available),
            rate: r,
            rate_confirmed_at: if r.is_some() { Some(Utc::now()) } else { None },
            withdrawable: !locked,
        }
    }

    const NOW_AGE: i64 = 24;

    #[test]
    fn parking_picks_the_best_yield_first() {
        let places = vec![
            place(2, 100, rate(0.04), false),
            place(3, 100, rate(0.01), false),
            place(4, 100, rate(0.025), false),
        ];
        let ranked = rank_parking(
            &places,
            Uuid::from_u128(1),
            "CAD",
            Duration::hours(NOW_AGE),
            Utc::now(),
        );
        assert_eq!(
            ranked.iter().map(|p| p.account_id).collect::<Vec<_>>(),
            vec![Uuid::from_u128(2), Uuid::from_u128(4), Uuid::from_u128(3)]
        );
    }

    #[test]
    fn parking_keeps_the_target_out_and_a_locked_place_out() {
        let places = vec![
            place(1, 100, rate(0.04), false), // the target itself
            place(3, 100, rate(0.30), true),  // a term deposit: locked
            place(4, 50, rate(0.02), false),
        ];
        let ranked = rank_parking(
            &places,
            Uuid::from_u128(1),
            "CAD",
            Duration::hours(NOW_AGE),
            Utc::now(),
        );
        assert_eq!(
            ranked.iter().map(|p| p.account_id).collect::<Vec<_>>(),
            vec![Uuid::from_u128(4)]
        );
    }

    #[test]
    fn parking_moves_the_excess_and_keeps_the_buffer() {
        let places = vec![place(2, 100, rate(0.04), false)];
        let ranked = rank_parking(
            &places,
            Uuid::from_u128(1),
            "CAD",
            Duration::hours(NOW_AGE),
            Utc::now(),
        );
        // 100 available, keep 25 -> park 75 in the best place.
        let leg = plan_parking(&ranked, d(100), d(25)).expect("a parking leg");
        assert_eq!(leg.account_id, Uuid::from_u128(2));
        assert_eq!(leg.amount, d(75));
        assert_eq!(leg.keep, d(25));
        // Nothing idle: no leg.
        assert!(plan_parking(&ranked, d(25), d(25)).is_none());
        assert!(plan_parking(&ranked, d(10), d(25)).is_none());
        // No place to park into: no leg.
        assert!(plan_parking(&[], d(100), d(25)).is_none());
    }

    fn ranked(places: &[FundingPlace], order: FundingOrder) -> Vec<FundingPlace> {
        rank(
            places,
            Uuid::from_u128(1),
            "CAD",
            order,
            Duration::hours(NOW_AGE),
            Utc::now(),
        )
    }

    #[test]
    fn the_caller_chooses_the_order() {
        let places = vec![
            place(2, 100, rate(0.04), false),
            place(3, 100, rate(0.01), false),
            place(4, 100, rate(0.025), false),
        ];
        let least = ranked(&places, FundingOrder::LeastYieldFirst);
        assert_eq!(
            least.iter().map(|p| p.account_id).collect::<Vec<_>>(),
            vec![Uuid::from_u128(3), Uuid::from_u128(4), Uuid::from_u128(2)]
        );
        let most = ranked(&places, FundingOrder::MostYieldFirst);
        assert_eq!(
            most.iter().map(|p| p.account_id).collect::<Vec<_>>(),
            vec![Uuid::from_u128(2), Uuid::from_u128(4), Uuid::from_u128(3)]
        );
    }

    #[test]
    fn the_target_account_is_not_a_source() {
        let places = vec![place(1, 100, rate(0.01), false)];
        assert_eq!(
            eligibility(
                &places[0],
                Uuid::from_u128(1),
                "CAD",
                Duration::hours(NOW_AGE),
                Utc::now()
            ),
            Err(Ineligible::Target)
        );
        assert!(ranked(&places, FundingOrder::LeastYieldFirst).is_empty());
    }

    #[test]
    fn an_empty_place_and_a_locked_place_are_not_sources() {
        let places = vec![
            place(2, 0, rate(0.01), false),
            place(3, 100, rate(0.30), true),
            place(4, 50, rate(0.02), false),
        ];
        let out = ranked(&places, FundingOrder::LeastYieldFirst);
        assert_eq!(
            out.iter().map(|p| p.account_id).collect::<Vec<_>>(),
            vec![Uuid::from_u128(4)]
        );
    }

    #[test]
    fn a_place_with_no_rate_is_unknown_not_cheap() {
        // A zero-yield product has a confirmed rate of zero; a product with
        // no rate parameter at all has no rate and is not a source.
        let no_rate = place(2, 100, None, false);
        let zeros = place(3, 100, rate(0.0), false);
        assert_eq!(
            eligibility(
                &no_rate,
                Uuid::from_u128(1),
                "CAD",
                Duration::hours(NOW_AGE),
                Utc::now()
            ),
            Err(Ineligible::RateUnknown)
        );
        assert!(eligibility(
            &zeros,
            Uuid::from_u128(1),
            "CAD",
            Duration::hours(NOW_AGE),
            Utc::now()
        )
        .is_ok());
    }

    #[test]
    fn a_stale_rate_is_unknown_until_reconfirmed() {
        let mut stale = place(2, 100, rate(0.01), false);
        stale.rate_confirmed_at = Some(Utc::now() - Duration::hours(48));
        assert_eq!(
            eligibility(
                &stale,
                Uuid::from_u128(1),
                "CAD",
                Duration::hours(NOW_AGE),
                Utc::now()
            ),
            Err(Ineligible::RateUnknown)
        );
        // Within the window it is a source again.
        stale.rate_confirmed_at = Some(Utc::now() - Duration::hours(1));
        assert!(eligibility(
            &stale,
            Uuid::from_u128(1),
            "CAD",
            Duration::hours(NOW_AGE),
            Utc::now()
        )
        .is_ok());
    }

    #[test]
    fn a_place_in_another_denomination_is_not_a_source() {
        let mut usd = place(2, 100, rate(0.01), false);
        usd.denomination = "USD".into();
        assert_eq!(
            eligibility(
                &usd,
                Uuid::from_u128(1),
                "CAD",
                Duration::hours(NOW_AGE),
                Utc::now()
            ),
            Err(Ineligible::Denomination)
        );
    }

    #[test]
    fn the_plan_takes_only_what_covers_the_shortfall() {
        let places = vec![
            place(2, 100, rate(0.01), false),
            place(3, 100, rate(0.02), false),
        ];
        let ranked_places = ranked(&places, FundingOrder::LeastYieldFirst);
        let legs = plan(&ranked_places, d(5));
        assert_eq!(
            legs,
            vec![TopUpLeg {
                account_id: Uuid::from_u128(2),
                amount: d(5)
            }]
        );
    }

    #[test]
    fn the_plan_spills_over_to_the_next_place() {
        let places = vec![
            place(2, 3, rate(0.01), false),
            place(3, 100, rate(0.02), false),
            place(4, 100, rate(0.03), false),
        ];
        let ranked_places = ranked(&places, FundingOrder::LeastYieldFirst);
        let legs = plan(&ranked_places, d(5));
        assert_eq!(
            legs,
            vec![
                TopUpLeg {
                    account_id: Uuid::from_u128(2),
                    amount: d(3)
                },
                TopUpLeg {
                    account_id: Uuid::from_u128(3),
                    amount: d(2)
                },
            ]
        );
        assert_eq!(plan_total(&legs), d(5));
    }

    #[test]
    fn a_place_never_gives_more_than_it_holds() {
        let places = vec![place(2, 7, rate(0.01), false)];
        let ranked_places = ranked(&places, FundingOrder::LeastYieldFirst);
        let legs = plan(&ranked_places, d(50));
        assert_eq!(plan_total(&legs), d(7));
    }

    #[test]
    fn a_covered_or_negative_shortfall_needs_no_legs() {
        let places = vec![place(2, 100, rate(0.01), false)];
        let ranked_places = ranked(&places, FundingOrder::LeastYieldFirst);
        assert!(plan(&ranked_places, d(0)).is_empty());
        assert!(plan(&ranked_places, d(-5)).is_empty());
    }

    #[test]
    fn an_unknown_order_word_is_not_silently_an_order() {
        assert_eq!(
            FundingOrder::parse("least_yield_first"),
            Some(FundingOrder::LeastYieldFirst)
        );
        assert_eq!(
            FundingOrder::parse("most_yield_first"),
            Some(FundingOrder::MostYieldFirst)
        );
        assert_eq!(FundingOrder::parse(""), None);
        assert_eq!(FundingOrder::parse("cheapest"), None);
    }

    // ── The repayment places (BRD-18) ────────────────────────────────────

    #[test]
    fn the_repayment_account_itself_is_a_repayment_source() {
        // A repayment moves money from a customer's own places into the
        // line's funding account, and the account they chose to be repaid
        // from is one of them - unlike a top-up, which never draws from the
        // account it is funding.
        let target = place(1, 100, rate(0.02), false);
        assert_eq!(
            eligibility(
                &target,
                Uuid::from_u128(1),
                "CAD",
                Duration::hours(NOW_AGE),
                Utc::now()
            ),
            Err(Ineligible::Target),
            "a top-up excludes the account it funds"
        );
        assert!(
            repayment_eligibility(&target, "CAD", Duration::hours(NOW_AGE), Utc::now()).is_ok(),
            "a repayment may draw from the repayment account itself"
        );
    }

    #[test]
    fn repayment_places_are_ranked_lowest_yield_first() {
        // The owner's ruling: a repayment is taken from where the money earns
        // the least, so the best-yielding money stays invested.
        let places = vec![
            place(1, 100, rate(0.04), false),
            place(2, 100, rate(0.01), false),
            place(3, 100, rate(0.025), false),
        ];
        let ranked_places = rank_repayment(
            &places,
            "CAD",
            FundingOrder::LeastYieldFirst,
            Duration::hours(NOW_AGE),
            Utc::now(),
        );
        assert_eq!(
            ranked_places
                .iter()
                .map(|p| p.account_id)
                .collect::<Vec<_>>(),
            vec![Uuid::from_u128(2), Uuid::from_u128(3), Uuid::from_u128(1)]
        );
    }

    #[test]
    fn a_repayment_skips_a_locked_or_stale_place() {
        let places = vec![
            place(1, 100, rate(0.30), true),
            place(2, 100, None, false),
            place(3, 100, rate(0.02), false),
        ];
        let ranked_places = rank_repayment(
            &places,
            "CAD",
            FundingOrder::LeastYieldFirst,
            Duration::hours(NOW_AGE),
            Utc::now(),
        );
        assert_eq!(
            ranked_places
                .iter()
                .map(|p| p.account_id)
                .collect::<Vec<_>>(),
            vec![Uuid::from_u128(3)]
        );
    }

    #[test]
    fn a_repayment_plan_takes_the_lowest_yield_place_first() {
        let places = vec![
            place(1, 30, rate(0.04), false),
            place(2, 30, rate(0.01), false),
        ];
        let ranked_places = rank_repayment(
            &places,
            "CAD",
            FundingOrder::LeastYieldFirst,
            Duration::hours(NOW_AGE),
            Utc::now(),
        );
        let legs = plan(&ranked_places, d(40));
        assert_eq!(plan_total(&legs), d(40));
        assert_eq!(
            legs.first().map(|l| l.account_id),
            Some(Uuid::from_u128(2)),
            "the lowest-yielding place pays first"
        );
    }
}
