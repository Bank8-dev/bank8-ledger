// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Deferred fee income - recognising a fee over the service it pays for.
//!
//! A bank charges an arrangement fee for a five-year loan and receives it on
//! day one. The cash arrived on day one, but the service - keeping the facility
//! available - is delivered over five years. Booking the whole fee to income
//! immediately overstates this year's profit and understates the next four. That
//! is a misstatement an auditor will find, and revenue recognition standards
//! require it be spread.
//!
//! The mechanism is a liability, not a timing table: the fee is credited to
//! *Unearned Fee Income* when received, and released to the product's fee-income
//! account as the service period elapses. At any moment the liability holds
//! exactly the fee not yet earned.
//!
//! # Two recognition methods
//!
//! * **Straight line** - equal slices. Simple, defensible for a fee that pays
//!   for an administrative service that is constant over the term.
//! * **Effective interest** - a larger share recognised early, because the
//!   outstanding balance (and therefore the value of the facility) is larger
//!   early. Applies where the fee is in substance an adjustment to the yield.
//!
//! # Default is immediate
//!
//! A product with no `fee_recognition` parameter recognises immediately, which
//! is exactly what the ledger did before this module existed. Switching a live
//! product's recognition method must be a decision, not a side-effect of an
//! upgrade.

use rust_decimal::Decimal;

/// How a fee is recognised over its service period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recognition {
    /// Recognise in full on receipt - the historical behaviour.
    Immediate,
    /// Equal amounts per period.
    StraightLine,
    /// In proportion to the outstanding balance, so more is earned earlier.
    EffectiveInterest,
}

impl Recognition {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "immediate" | "" => Some(Self::Immediate),
            "straight_line" | "straightline" => Some(Self::StraightLine),
            "effective_interest" | "effectiveinterest" => Some(Self::EffectiveInterest),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::StraightLine => "straight_line",
            Self::EffectiveInterest => "effective_interest",
        }
    }

    /// Whether this method defers anything at all.
    pub fn is_deferred(self) -> bool {
        !matches!(self, Self::Immediate)
    }
}

/// Why a deferred fee could not be created or released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeferredFeeError {
    NonPositiveAmount {
        amount: Decimal,
    },
    NonPositiveTerm {
        months: i32,
    },
    /// A release that would take the unearned balance below zero.
    OverRelease {
        requested: Decimal,
        remaining: Decimal,
    },
    /// A period outside the fee's service life.
    PeriodOutOfRange {
        period: i32,
        term: i32,
    },
}

impl std::fmt::Display for DeferredFeeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonPositiveAmount { amount } => {
                write!(f, "deferred fee amount must be positive, got {amount}")
            }
            Self::NonPositiveTerm { months } => {
                write!(f, "service period must be positive, got {months} months")
            }
            Self::OverRelease {
                requested,
                remaining,
            } => write!(
                f,
                "cannot release {requested}: only {remaining} remains unearned"
            ),
            Self::PeriodOutOfRange { period, term } => {
                write!(
                    f,
                    "period {period} is outside the service life of {term} months"
                )
            }
        }
    }
}

impl std::error::Error for DeferredFeeError {}

fn round_to(value: Decimal, scale: u32) -> Decimal {
    value.round_dp(scale)
}

/// A fee to be recognised over a service period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredFee {
    pub amount: Decimal,
    pub term_months: i32,
    pub method: Recognition,
    pub scale: u32,
}

impl DeferredFee {
    pub fn validate(&self) -> Result<(), DeferredFeeError> {
        if self.amount <= Decimal::ZERO {
            return Err(DeferredFeeError::NonPositiveAmount {
                amount: self.amount,
            });
        }
        if self.term_months <= 0 {
            return Err(DeferredFeeError::NonPositiveTerm {
                months: self.term_months,
            });
        }
        Ok(())
    }

    /// The amount to release for a given period (1-based).
    ///
    /// The final period absorbs the rounding residual so the releases sum
    /// exactly to the fee - the same rule the amortization engine follows, and
    /// for the same reason: a liability that does not close to zero leaves an
    /// unexplained balance on the balance sheet forever.
    pub fn release_for_period(&self, period: i32) -> Result<Decimal, DeferredFeeError> {
        self.validate()?;
        if period < 1 || period > self.term_months {
            return Err(DeferredFeeError::PeriodOutOfRange {
                period,
                term: self.term_months,
            });
        }
        match self.method {
            Recognition::Immediate => {
                // Recognised in full on receipt, so there is nothing to release.
                Ok(Decimal::ZERO)
            }
            Recognition::StraightLine => {
                let remaining_before = self.remaining_before(period)?;
                if period == self.term_months {
                    // Final period takes everything left.
                    return Ok(remaining_before);
                }
                Ok(round_to(
                    self.amount / Decimal::from(self.term_months),
                    self.scale,
                ))
            }
            Recognition::EffectiveInterest => {
                let remaining_before = self.remaining_before(period)?;
                if period == self.term_months {
                    return Ok(remaining_before);
                }
                // Weight each period by the balance outstanding during it.
                // Period p of N has (N - p + 1) units of balance outstanding,
                // so the total weight is the triangular number N(N+1)/2 and the
                // period's share is (N - p + 1) / sum.
                let n = Decimal::from(self.term_months);
                let total_weight = n * (n + Decimal::ONE) / Decimal::from(2);
                let weight = n - Decimal::from(period) + Decimal::ONE;
                Ok(round_to(self.amount * weight / total_weight, self.scale))
            }
        }
    }

    /// The unearned balance remaining before `period` is released.
    pub fn remaining_before(&self, period: i32) -> Result<Decimal, DeferredFeeError> {
        let mut remaining = self.amount;
        for p in 1..period {
            remaining -= self.release_for_period_no_residual(p)?;
        }
        Ok(remaining.max(Decimal::ZERO))
    }

    /// The release for a period computed without the final-period residual
    /// sweep. Used internally to accumulate, so `remaining_before` cannot
    /// recurse into itself.
    fn release_for_period_no_residual(&self, period: i32) -> Result<Decimal, DeferredFeeError> {
        if period < 1 || period > self.term_months {
            return Err(DeferredFeeError::PeriodOutOfRange {
                period,
                term: self.term_months,
            });
        }
        match self.method {
            Recognition::Immediate => Ok(Decimal::ZERO),
            Recognition::StraightLine => Ok(round_to(
                self.amount / Decimal::from(self.term_months),
                self.scale,
            )),
            Recognition::EffectiveInterest => {
                let n = Decimal::from(self.term_months);
                let total_weight = n * (n + Decimal::ONE) / Decimal::from(2);
                let weight = n - Decimal::from(period) + Decimal::ONE;
                Ok(round_to(self.amount * weight / total_weight, self.scale))
            }
        }
    }

    /// What has been recognised after `periods` full periods.
    pub fn recognised_after(&self, periods: i32) -> Decimal {
        if !self.method.is_deferred() {
            return self.amount;
        }
        let last = periods.min(self.term_months).max(0);
        let mut recognised = Decimal::ZERO;
        for p in 1..=last {
            // Use the residual-aware release so the total matches what the
            // scheduled runs actually book.
            if let Ok(v) = self.release_for_period(p) {
                recognised += v;
            }
        }
        round_to(recognised.min(self.amount), self.scale)
    }

    /// The unearned liability after `periods` full periods.
    pub fn unearned_after(&self, periods: i32) -> Decimal {
        if !self.method.is_deferred() {
            return Decimal::ZERO;
        }
        round_to(self.amount - self.recognised_after(periods), self.scale)
    }

    /// Validate a release against what actually remains.
    pub fn check_release(
        &self,
        remaining: Decimal,
        release: Decimal,
    ) -> Result<(), DeferredFeeError> {
        if release > remaining {
            return Err(DeferredFeeError::OverRelease {
                requested: release,
                remaining,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal literal")
    }

    fn fee(amount: &str, months: i32, method: Recognition) -> DeferredFee {
        DeferredFee {
            amount: d(amount),
            term_months: months,
            method,
            scale: 2,
        }
    }

    #[test]
    fn immediate_recognition_defers_nothing() {
        let f = fee("1000", 60, Recognition::Immediate);
        assert!(!f.method.is_deferred());
        assert_eq!(f.release_for_period(1).expect("r"), Decimal::ZERO);
        assert_eq!(f.recognised_after(0), d("1000"));
        assert_eq!(f.unearned_after(0), Decimal::ZERO);
    }

    #[test]
    fn straight_line_splits_the_fee_evenly() {
        let f = fee("1200", 12, Recognition::StraightLine);
        assert_eq!(f.release_for_period(1).expect("r"), d("100.00"));
        assert_eq!(f.release_for_period(6).expect("r"), d("100.00"));
    }

    #[test]
    fn the_releases_sum_exactly_to_the_fee() {
        // The residual rule: a fee that does not divide evenly must still close
        // to zero, or the liability never clears.
        for (amount, months) in [("1000", 3), ("1000", 7), ("1234.56", 5), ("99.99", 12)] {
            let f = fee(amount, months, Recognition::StraightLine);
            let total: Decimal = (1..=months)
                .map(|p| f.release_for_period(p).expect("release"))
                .sum();
            assert_eq!(
                total,
                d(amount),
                "releases for {amount} over {months} months must sum exactly"
            );
        }
    }

    #[test]
    fn effective_interest_recognises_more_early() {
        let f = fee("1200", 12, Recognition::EffectiveInterest);
        let first = f.release_for_period(1).expect("r");
        let last = f.release_for_period(12).expect("r");
        assert!(
            first > last,
            "the first period carries more outstanding balance: {first} vs {last}"
        );
    }

    #[test]
    fn effective_interest_also_closes_exactly() {
        for (amount, months) in [("1000", 3), ("1000", 12), ("1234.56", 24)] {
            let f = fee(amount, months, Recognition::EffectiveInterest);
            let total: Decimal = (1..=months)
                .map(|p| f.release_for_period(p).expect("release"))
                .sum();
            assert_eq!(
                total,
                d(amount),
                "effective-interest releases for {amount}/{months} must close"
            );
        }
    }

    #[test]
    fn effective_interest_is_never_negative_in_any_period() {
        let f = fee("1000", 24, Recognition::EffectiveInterest);
        for p in 1..=24 {
            assert!(f.release_for_period(p).expect("r") >= Decimal::ZERO);
        }
    }

    #[test]
    fn the_unearned_balance_decreases_monotonically() {
        let f = fee("1200", 12, Recognition::StraightLine);
        let mut previous = f.unearned_after(0);
        for p in 1..=12 {
            let now = f.unearned_after(p);
            assert!(now <= previous, "unearned balance must never rise at {p}");
            previous = now;
        }
        assert_eq!(previous, Decimal::ZERO, "and must reach zero at the end");
    }

    #[test]
    fn unearned_plus_recognised_always_equals_the_fee() {
        let f = fee("1234.56", 7, Recognition::EffectiveInterest);
        for p in 0..=7 {
            assert_eq!(
                f.unearned_after(p) + f.recognised_after(p),
                d("1234.56"),
                "conservation must hold at period {p}"
            );
        }
    }

    #[test]
    fn a_period_outside_the_service_life_is_refused() {
        let f = fee("1000", 12, Recognition::StraightLine);
        assert!(matches!(
            f.release_for_period(0),
            Err(DeferredFeeError::PeriodOutOfRange { .. })
        ));
        assert!(matches!(
            f.release_for_period(13),
            Err(DeferredFeeError::PeriodOutOfRange { .. })
        ));
    }

    #[test]
    fn a_non_positive_amount_or_term_is_refused() {
        assert!(matches!(
            fee("0", 12, Recognition::StraightLine).validate(),
            Err(DeferredFeeError::NonPositiveAmount { .. })
        ));
        assert!(matches!(
            fee("100", 0, Recognition::StraightLine).validate(),
            Err(DeferredFeeError::NonPositiveTerm { .. })
        ));
    }

    #[test]
    fn an_over_release_is_refused() {
        let f = fee("1000", 12, Recognition::StraightLine);
        assert_eq!(
            f.check_release(d("500"), d("600")),
            Err(DeferredFeeError::OverRelease {
                requested: d("600"),
                remaining: d("500")
            })
        );
        assert!(f.check_release(d("500"), d("500")).is_ok());
    }

    #[test]
    fn recognition_round_trips_and_defaults_to_immediate() {
        for m in [
            Recognition::Immediate,
            Recognition::StraightLine,
            Recognition::EffectiveInterest,
        ] {
            assert_eq!(Recognition::parse(m.as_str()), Some(m));
        }
        assert_eq!(Recognition::parse(""), Some(Recognition::Immediate));
        assert_eq!(Recognition::parse("declining"), None, "must not be guessed");
    }

    #[test]
    fn a_one_period_fee_releases_in_full() {
        let f = fee("500", 1, Recognition::StraightLine);
        assert_eq!(f.release_for_period(1).expect("r"), d("500.00"));
    }
}
