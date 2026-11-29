// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Equity holdings and profit distribution.
//!
//! A bank declares a dividend out of retained earnings and pays it to whoever
//! holds its shares. Two things make that a ledger problem rather than a
//! treasury one:
//!
//! * **The money leaves equity and arrives in a customer account.** That is a
//!   double entry (debit retained earnings, credit the holder), not a memo.
//! * **The split must be exact.** A declared distribution is a fixed amount of
//!   money. Dividing it among holders at a rate per unit produces fractions of
//!   a cent, and if those are rounded independently the parts do not sum to the
//!   whole - the bank would either pay out more than it declared or strand a
//!   residual on the liability forever. [`allocate`] exists to make that
//!   impossible.
//!
//! # What this module deliberately does not model
//!
//! Share *issuance*, transfers, certificates and treasury dealing. A bank's
//! shares outstanding are a fact recorded in the general ledger - an equity
//! account balance - and this module reads holdings, it does not create them.
//! What is genuinely absent in a core ledger is the link from a distribution to
//! the people entitled to it, and the arithmetic of that split. That is the
//! scope here.
//!
//! # Distributions are taxed at source
//!
//! Many jurisdictions withhold tax on a dividend. The withholding is the same
//! mechanism as interest withholding, so it reuses [`crate::tax`] and posts to
//! the *Tax Payable* liability - never to income, because the bank never owned
//! that money.

use rust_decimal::{Decimal, RoundingStrategy};
use uuid::Uuid;

/// The class of share a holding represents.
///
/// The distinction that matters to a distribution is that each class is
/// declared and paid separately: a bank declares "5% on the preference shares"
/// and a different rate, or none, on the ordinary. They cannot share a
/// distribution because they do not share a rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareClass {
    /// Common equity - paid last, variable rate.
    Ordinary,
    /// Fixed-preference equity - paid first, usually a stated rate.
    Preference,
}

impl ShareClass {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ordinary" | "common" | "equity" => Some(Self::Ordinary),
            "preference" | "preferred" | "pref" => Some(Self::Preference),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Preference => "preference",
        }
    }
}

/// One holder's position in a class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// The customer account that holds the shares and receives the payment.
    pub account_id: Uuid,
    pub class: ShareClass,
    /// Units held. Fractional units are permitted - a distribution is money, and
    /// the unit count is only ever a weight.
    pub units: Decimal,
}

/// One holder's share of a declared distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    pub account_id: Uuid,
    /// The portion of the declared amount this holder receives, before tax.
    pub gross: Decimal,
}

/// Why a distribution could not be computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistributionError {
    /// Nothing to distribute among - posting an empty batch would be a silent
    /// no-op that looks like a paid dividend.
    NoHolders { class: ShareClass },
    /// The declared amount must be positive; a zero distribution is not a
    /// distribution and a negative one is a clawback, which is a different event.
    NonPositiveAmount { amount: Decimal },
    /// A negative rate would reverse the sign of the payout.
    NegativeRate { rate: Decimal },
    /// Units must be positive, or a holder is being used as a negative weight to
    /// divert someone else's share.
    NonPositiveUnits { account_id: Uuid, units: Decimal },
    /// Every holder has zero units, so the declared amount has no weights to
    /// divide by.
    ZeroTotalUnits { class: ShareClass },
}

impl std::fmt::Display for DistributionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHolders { class } => {
                write!(
                    f,
                    "no active holders of {} shares to distribute to",
                    class.as_str()
                )
            }
            Self::NonPositiveAmount { amount } => {
                write!(f, "declared distribution must be positive, got {amount}")
            }
            Self::NegativeRate { rate } => write!(f, "distribution rate {rate} is negative"),
            Self::NonPositiveUnits { account_id, units } => write!(
                f,
                "holder {account_id} has non-positive units ({units}); units are weights, \\
                 not signed positions"
            ),
            Self::ZeroTotalUnits { class } => write!(
                f,
                "the {} holdings have zero units between them, so there is nothing to weight by",
                class.as_str()
            ),
        }
    }
}

impl std::error::Error for DistributionError {}

fn round_to(value: Decimal, scale: u32) -> Decimal {
    value.round_dp(scale)
}

/// Split a declared amount among holders in proportion to their units.
///
/// # Why largest remainder
///
/// Rounding each holder's share independently loses or creates money. Three
/// holders of a $100.00 distribution at a third each are owed $33.333..., which
/// rounds to $33.33 three times - $99.99 distributed, a cent left behind every
/// period, and a liability that never clears. Rounding up instead pays $100.02,
/// more than was declared.
///
/// Largest remainder fixes it: floor every share, then hand the leftover units
/// of currency out one at a time to the holders with the largest fractional
/// parts. The result sums to the declared amount exactly, and the tie-break is
/// the account id so two runs over the same data agree.
///
/// # Errors
///
/// Refuses rather than paying nothing when there are no holders, when the
/// declared amount is not positive, or when a holder's units are not positive.
pub fn allocate(
    gross: Decimal,
    holders: &[Holding],
    scale: u32,
) -> Result<Vec<Allocation>, DistributionError> {
    let class = holders
        .first()
        .map(|h| h.class)
        .unwrap_or(ShareClass::Ordinary);
    if holders.is_empty() {
        return Err(DistributionError::NoHolders { class });
    }
    if gross <= Decimal::ZERO {
        return Err(DistributionError::NonPositiveAmount { amount: gross });
    }

    let mut total_units = Decimal::ZERO;
    for h in holders {
        if h.units <= Decimal::ZERO {
            return Err(DistributionError::NonPositiveUnits {
                account_id: h.account_id,
                units: h.units,
            });
        }
        total_units += h.units;
    }
    if total_units <= Decimal::ZERO {
        return Err(DistributionError::ZeroTotalUnits { class });
    }

    // The smallest unit of currency at this scale, e.g. 0.01 at scale 2.
    let step = Decimal::new(1, scale);

    // Floor each exact share to the currency step, remembering what was dropped.
    let mut planned: Vec<(Uuid, Decimal, Decimal)> = Vec::with_capacity(holders.len());
    let mut distributed = Decimal::ZERO;
    for h in holders {
        let exact = gross * h.units / total_units;
        // A true FLOOR at the currency scale - not `round_dp`, which is
        // half-up. Rounding half-up can round a share UP, and clamping that with
        // `.min(exact)` returns the unrounded value, leaving a holder with more
        // decimal places than the currency has. Rounding toward zero is the only
        // operation that guarantees `floored <= exact` at exactly `scale` dp.
        let floored = exact.round_dp_with_strategy(scale, RoundingStrategy::ToZero);
        distributed += floored;
        planned.push((h.account_id, floored, exact - floored));
    }

    // Hand out what flooring left behind, largest fractional part first.
    //
    // Quantised to the currency step so the loop always terminates: a caller who
    // passes an amount with more precision than the scale would otherwise leave
    // a leftover that is not a whole number of steps, and decrementing it by
    // `step` forever would hang a scheduled job.
    let mut leftover =
        (gross - distributed).round_dp_with_strategy(scale, RoundingStrategy::ToZero);
    if !leftover.is_zero() {
        let mut order: Vec<usize> = (0..planned.len()).collect();
        order.sort_by(|&a, &b| {
            planned[b]
                .2
                .cmp(&planned[a].2)
                // Deterministic tie-break so a rerun allocates identically.
                .then_with(|| planned[a].0.cmp(&planned[b].0))
        });
        // Bounded by construction, but capped so a future change to the
        // quantisation above cannot turn this into an infinite loop in COB.
        let mut guard = 0usize;
        let max_steps = (gross / step)
            .trunc()
            .to_string()
            .parse::<usize>()
            .unwrap_or(usize::MAX);
        while leftover > Decimal::ZERO && guard <= max_steps {
            let target = order[guard % order.len()];
            planned[target].1 += step;
            leftover -= step;
            guard += 1;
        }
    }

    Ok(planned
        .into_iter()
        .map(|(account_id, gross, _)| Allocation { account_id, gross })
        .collect())
}

/// What a distribution costs out of retained earnings.
///
/// The rate is applied to the *total units of the class*, not summed per holder,
/// so the declared amount does not depend on how the holdings happen to be
/// fragmented. Rounding then happens once, at declaration.
pub fn gross_for(rate_per_unit: Decimal, units: Decimal, scale: u32) -> Decimal {
    round_to(rate_per_unit * units, scale)
}

/// Validate a rate before a distribution is declared.
pub fn check_rate(rate_per_unit: Decimal) -> Result<(), DistributionError> {
    if rate_per_unit < Decimal::ZERO {
        return Err(DistributionError::NegativeRate {
            rate: rate_per_unit,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal literal")
    }

    fn holder(units: &str) -> Holding {
        Holding {
            account_id: Uuid::nil(),
            class: ShareClass::Ordinary,
            units: d(units),
        }
    }

    fn holder_at(id: u128, units: &str) -> Holding {
        Holding {
            account_id: Uuid::from_u128(id),
            class: ShareClass::Ordinary,
            units: d(units),
        }
    }

    #[test]
    fn an_even_split_is_exact() {
        let hs = vec![holder("100"), holder("100"), holder("100")];
        let out = allocate(d("300"), &hs, 2).expect("ok");
        assert_eq!(out.len(), 3);
        for a in &out {
            assert_eq!(a.gross, d("100.00"));
        }
    }

    #[test]
    fn an_indivisible_amount_still_sums_to_the_whole() {
        // The case that motivates largest remainder: 100.00 across three equal
        // holders. Naive rounding leaves a cent behind; largest remainder must
        // not.
        let hs = vec![holder("1"), holder("1"), holder("1")];
        let out = allocate(d("100"), &hs, 2).expect("ok");
        let total: Decimal = out.iter().map(|a| a.gross).sum();
        assert_eq!(total, d("100"), "the parts must sum to the declared amount");
        // Two holders get 33.34 and one gets 33.32, or some exact split of 100
        // - never a total of 99.99 or 100.01.
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn no_cent_is_created_or_destroyed_across_many_shapes() {
        // Property-style sweep: every declared amount must be distributed
        // exactly, whatever the unit weights look like.
        let weights = ["1", "3", "7", "11", "0.5", "1.25"];
        for w in weights {
            for amount in ["0.01", "1", "99.99", "1234.56", "1000000.00"] {
                let hs = vec![
                    holder_at(1, w),
                    holder_at(2, w),
                    holder_at(3, w),
                    holder_at(4, "13.7"),
                ];
                let out = allocate(d(amount), &hs, 2).expect("ok");
                let total: Decimal = out.iter().map(|a| a.gross).sum();
                assert_eq!(
                    total,
                    d(amount),
                    "weights {w} amount {amount} must distribute exactly"
                );
            }
        }
    }

    #[test]
    fn allocation_is_proportional_to_units() {
        let hs = vec![holder_at(1, "100"), holder_at(2, "300")];
        let out = allocate(d("400"), &hs, 2).expect("ok");
        assert_eq!(out[0].gross, d("100.00"), "a quarter of the units");
        assert_eq!(out[1].gross, d("300.00"), "three quarters");
    }

    #[test]
    fn the_result_is_stable_within_a_run() {
        // Same inputs, same allocation - including the tie-break.
        let hs = vec![holder_at(7, "1"), holder_at(3, "1"), holder_at(9, "1")];
        let a = allocate(d("10"), &hs, 2).expect("ok");
        let b = allocate(d("10"), &hs, 2).expect("ok");
        assert_eq!(a, b);
    }

    #[test]
    fn an_empty_holder_set_is_refused_rather_than_paying_nothing() {
        let err = allocate(d("100"), &[], 2).expect_err("must refuse");
        assert!(matches!(err, DistributionError::NoHolders { .. }));
    }

    #[test]
    fn a_non_positive_declaration_is_refused() {
        let hs = vec![holder("10")];
        assert!(matches!(
            allocate(Decimal::ZERO, &hs, 2).expect_err("must refuse"),
            DistributionError::NonPositiveAmount { .. }
        ));
        assert!(matches!(
            allocate(d("-5"), &hs, 2).expect_err("must refuse"),
            DistributionError::NonPositiveAmount { .. }
        ));
    }

    #[test]
    fn negative_units_are_refused() {
        // A negative weight would divert another holder's share.
        let hs = vec![holder_at(1, "10"), holder_at(2, "-2")];
        let err = allocate(d("100"), &hs, 2).expect_err("must refuse");
        assert!(matches!(err, DistributionError::NonPositiveUnits { .. }));
    }

    #[test]
    fn zero_units_for_everyone_is_refused() {
        let hs = vec![holder_at(1, "0"), holder_at(2, "0")];
        let err = allocate(d("100"), &hs, 2).expect_err("must refuse");
        assert!(matches!(
            err,
            DistributionError::NonPositiveUnits { .. } | DistributionError::ZeroTotalUnits { .. }
        ));
    }

    #[test]
    fn a_negative_rate_is_refused() {
        assert!(matches!(
            check_rate(d("-0.01")).expect_err("must refuse"),
            DistributionError::NegativeRate { .. }
        ));
        assert!(check_rate(Decimal::ZERO).is_ok());
    }

    #[test]
    fn gross_scales_with_units_at_the_currency_scale() {
        assert_eq!(gross_for(d("0.05"), d("1000"), 2), d("50.00"));
        // 0.033 * 3 = 0.099 -> 0.10 at scale 2.
        assert_eq!(gross_for(d("0.033"), d("3"), 2), d("0.10"));
    }

    #[test]
    fn share_class_round_trips_and_rejects_nonsense() {
        for c in [ShareClass::Ordinary, ShareClass::Preference] {
            assert_eq!(ShareClass::parse(c.as_str()), Some(c));
        }
        assert_eq!(ShareClass::parse("common"), Some(ShareClass::Ordinary));
        assert_eq!(ShareClass::parse("preferred"), Some(ShareClass::Preference));
        assert_eq!(ShareClass::parse("warrant"), None);
    }

    #[test]
    fn a_tiny_declaration_still_reaches_one_holder() {
        // One cent among many holders cannot be split, but it must not vanish.
        let hs = vec![holder_at(1, "1"), holder_at(2, "1"), holder_at(3, "1")];
        let out = allocate(d("0.01"), &hs, 2).expect("ok");
        let total: Decimal = out.iter().map(|a| a.gross).sum();
        assert_eq!(total, d("0.01"));
        assert_eq!(out.iter().filter(|a| !a.gross.is_zero()).count(), 1);
    }

    #[test]
    fn an_over_precise_amount_does_not_hang() {
        // `allocate` is public and a caller could pass more precision than the
        // currency has. The remainder loop must still terminate - a hang in a
        // scheduled distribution would stop the whole COB run.
        let hs = vec![holder_at(1, "1"), holder_at(2, "1")];
        let out = allocate(d("100.005"), &hs, 2).expect("ok");
        let total: Decimal = out.iter().map(|a| a.gross).sum();
        assert!(
            total <= d("100.01"),
            "must never distribute more than declared"
        );
        assert!(total >= d("100.00"), "and must not lose a whole cent");
    }
}
