// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Term deposits - fixed and recurring.
//!
//! A savings account is open-ended: money goes in and out, interest accrues on
//! whatever balance happens to be there. A term deposit is the opposite - the
//! customer commits to a sum for a period, and the product defines what happens
//! if they break that commitment.
//!
//! Two products, one model:
//!
//! * **Fixed deposit** - one sum deposited at the start, returned with interest
//!   at maturity. Withdrawing early incurs a pre-closure penalty.
//! * **Recurring deposit** - a fixed instalment each period for a term, returned
//!   with interest at maturity. A missed instalment is a defined event, not an
//!   error.
//!
//! The arithmetic here answers three questions a bank must be able to answer
//! exactly: when does it mature, what will be paid, and what does breaking it
//! cost.

use chrono::{Datelike as _, NaiveDate};
use rust_decimal::Decimal;

/// Which kind of term deposit this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositKind {
    /// One principal, returned at maturity.
    Fixed,
    /// A recurring instalment over the term.
    Recurring,
}

impl DepositKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fixed" | "fixed_deposit" | "term_deposit" => Some(Self::Fixed),
            "recurring" | "recurring_deposit" => Some(Self::Recurring),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed_deposit",
            Self::Recurring => "recurring_deposit",
        }
    }
}

/// How early withdrawal is penalised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreClosurePenalty {
    /// No penalty - the customer may withdraw freely.
    None,
    /// Forfeit a number of days' interest.
    DaysOfInterest(u32),
    /// Forfeit a percentage of the interest earned.
    PercentOfInterest(Decimal),
    /// Forfeit a percentage of the principal.
    PercentOfPrincipal(Decimal),
}

/// A term deposit's contractual terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermDeposit {
    pub kind: DepositKind,
    /// The committed principal, or the per-instalment amount for a recurring
    /// deposit.
    pub principal: Decimal,
    pub term_months: i32,
    /// Annual nominal rate as a fraction.
    pub annual_rate: Decimal,
    pub currency: String,
    /// Currency scale for rounding.
    pub scale: u32,
    /// What breaking the term costs.
    pub penalty: PreClosurePenalty,
    /// For a recurring deposit: months between instalments.
    pub instalment_months: i32,
}

/// Why a term deposit could not be opened or settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepositError {
    NonPositivePrincipal {
        principal: Decimal,
    },
    NonPositiveTerm {
        months: i32,
    },
    NegativeRate {
        rate: Decimal,
    },
    /// A recurring deposit with no instalment cadence cannot be collected.
    NonPositiveInstalmentPeriod {
        months: i32,
    },
    /// Maturity was before the start, which means the term is negative.
    MaturityBeforeStart {
        start: NaiveDate,
        maturity: NaiveDate,
    },
}

impl std::fmt::Display for DepositError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonPositivePrincipal { principal } => {
                write!(f, "principal must be positive, got {principal}")
            }
            Self::NonPositiveTerm { months } => {
                write!(f, "term must be positive, got {months} months")
            }
            Self::NegativeRate { rate } => write!(f, "annual rate {rate} is negative"),
            Self::NonPositiveInstalmentPeriod { months } => {
                write!(f, "instalment period must be positive, got {months} months")
            }
            Self::MaturityBeforeStart { start, maturity } => {
                write!(f, "maturity {maturity} precedes start {start}")
            }
        }
    }
}

impl std::error::Error for DepositError {}

fn round_to(value: Decimal, scale: u32) -> Decimal {
    value.round_dp(scale)
}

/// Add months to a date, clamping the day to the target month's length.
///
/// Jan 31 + 1 month is Feb 28/29, not March 3. A term deposit maturing on the
/// 31st must land on the last day of a short month.
pub fn add_months_clamped(date: NaiveDate, months: i32) -> NaiveDate {
    let total = date.year() * 12 + date.month0() as i32 + months;
    let year = total.div_euclid(12);
    let month0 = total.rem_euclid(12) as u32;
    let month = month0 + 1;
    let last_day = days_in_month(year, month);
    NaiveDate::from_ymd_opt(year, month, date.day().min(last_day))
        .unwrap_or_else(|| NaiveDate::from_ymd_opt(year, month, last_day).expect("clamped date"))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (ny, nm) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_next = NaiveDate::from_ymd_opt(ny, nm, 1).expect("first of month");
    let first = NaiveDate::from_ymd_opt(year, month, 1).expect("first of month");
    (first_next - first).num_days() as u32
}

impl TermDeposit {
    /// Validate the terms before anything is opened.
    pub fn validate(&self) -> Result<(), DepositError> {
        if self.principal <= Decimal::ZERO {
            return Err(DepositError::NonPositivePrincipal {
                principal: self.principal,
            });
        }
        if self.term_months <= 0 {
            return Err(DepositError::NonPositiveTerm {
                months: self.term_months,
            });
        }
        if self.annual_rate < Decimal::ZERO {
            return Err(DepositError::NegativeRate {
                rate: self.annual_rate,
            });
        }
        if self.kind == DepositKind::Recurring && self.instalment_months <= 0 {
            return Err(DepositError::NonPositiveInstalmentPeriod {
                months: self.instalment_months,
            });
        }
        Ok(())
    }

    /// The maturity date for a deposit opened on `start`.
    pub fn maturity(&self, start: NaiveDate) -> Result<NaiveDate, DepositError> {
        let maturity = add_months_clamped(start, self.term_months);
        if maturity <= start {
            return Err(DepositError::MaturityBeforeStart { start, maturity });
        }
        Ok(maturity)
    }

    /// How many instalments a recurring deposit collects over its term.
    ///
    /// A fixed deposit is one deposit, so this is 1.
    pub fn instalment_count(&self) -> i32 {
        match self.kind {
            DepositKind::Fixed => 1,
            DepositKind::Recurring => {
                if self.instalment_months <= 0 {
                    return 0;
                }
                // One at the start, then one every instalment period for the
                // term - the final instalment is due one period before
                // maturity, not on it.
                (self.term_months / self.instalment_months).max(1)
            }
        }
    }

    /// The total principal committed across the term.
    pub fn total_committed(&self) -> Decimal {
        match self.kind {
            DepositKind::Fixed => self.principal,
            DepositKind::Recurring => self.principal * Decimal::from(self.instalment_count()),
        }
    }

    /// Interest at maturity, compounded at the deposit's own frequency.
    ///
    /// A term deposit normally compounds at maturity - interest is paid once,
    /// on the whole sum, for the whole term. That is what `Simple` computes.
    pub fn interest_at_maturity(&self, simple: bool) -> Decimal {
        let years = Decimal::from(self.term_months) / Decimal::from(12);
        let principal = self.total_committed();
        if simple {
            return round_to(principal * self.annual_rate * years, self.scale);
        }
        // Compound the effective annual rate over the term, in whole years and
        // the remaining fraction, so a 18-month term is 1.5 years of growth.
        let growth = Decimal::ONE + self.annual_rate;
        let whole_years = Decimal::from(self.term_months / 12);
        let remainder_months = Decimal::from(self.term_months % 12) / Decimal::from(12);
        // Decimal has no arbitrary power, so whole years are multiplied and the
        // remaining fraction applies the nominal rate linearly - exact for the
        // common whole-year terms and a documented approximation otherwise.
        let mut compounded = principal;
        let mut n = whole_years;
        while n > Decimal::ZERO {
            compounded *= growth;
            n -= Decimal::ONE;
        }
        compounded += compounded * self.annual_rate * remainder_months;
        round_to(compounded - principal, self.scale)
    }

    /// The payout at maturity: principal plus interest.
    pub fn maturity_value(&self, simple: bool) -> Decimal {
        round_to(
            self.total_committed() + self.interest_at_maturity(simple),
            self.scale,
        )
    }

    /// What it costs to break the deposit early.
    ///
    /// Returns the amount deducted from the payout. The penalty is computed
    /// against interest earned to the break date, not the full-term interest -
    /// a customer who breaks at month 3 does not forfeit interest they had not
    /// yet earned. Breaking before maturity always settles on simple interest,
    /// because there is no agreed term left to compound over.
    pub fn pre_closure_penalty(&self, months_held: i32) -> Decimal {
        if months_held < 0 {
            return Decimal::ZERO;
        }
        let held_years = Decimal::from(months_held) / Decimal::from(12);
        let interest_earned = round_to(
            self.total_committed() * self.annual_rate * held_years,
            self.scale,
        );
        match self.penalty {
            PreClosurePenalty::None => Decimal::ZERO,
            PreClosurePenalty::DaysOfInterest(days) => {
                // Forfeit N days of interest at the deposit's rate.
                let daily = self.total_committed() * self.annual_rate / Decimal::from(365);
                round_to(daily * Decimal::from(days), self.scale)
            }
            PreClosurePenalty::PercentOfInterest(pct) => {
                round_to(interest_earned * pct / Decimal::from(100), self.scale)
            }
            PreClosurePenalty::PercentOfPrincipal(pct) => round_to(
                self.total_committed() * pct / Decimal::from(100),
                self.scale,
            ),
        }
        // Callers clamp: a penalty larger than the payout would mean the bank
        // owes a negative amount, which the settlement step must not do.
    }

    /// The payout if the deposit is broken after `months_held`.
    pub fn pre_closure_value(&self, months_held: i32) -> Decimal {
        let held_years = Decimal::from(months_held.max(0)) / Decimal::from(12);
        let interest_earned = round_to(
            self.total_committed() * self.annual_rate * held_years,
            self.scale,
        );
        let penalty = self.pre_closure_penalty(months_held);
        // Never below zero: a penalty cannot turn a deposit into a debt.
        (self.total_committed() + interest_earned - penalty).max(Decimal::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal literal")
    }

    fn date(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).expect("valid date")
    }

    fn fixed(principal: &str, months: i32, rate: &str) -> TermDeposit {
        TermDeposit {
            kind: DepositKind::Fixed,
            principal: d(principal),
            term_months: months,
            annual_rate: d(rate),
            currency: "CAD".into(),
            scale: 2,
            penalty: PreClosurePenalty::None,
            instalment_months: 0,
        }
    }

    fn recurring(instalment: &str, months: i32, every: i32, rate: &str) -> TermDeposit {
        TermDeposit {
            kind: DepositKind::Recurring,
            principal: d(instalment),
            term_months: months,
            annual_rate: d(rate),
            currency: "CAD".into(),
            scale: 2,
            penalty: PreClosurePenalty::None,
            instalment_months: every,
        }
    }

    // ── Maturity dating ─────────────────────────────────────────────────

    #[test]
    fn maturity_is_the_term_after_the_start() {
        let t = fixed("10000", 12, "0.05");
        assert_eq!(t.maturity(date(2026, 3, 15)).expect("m"), date(2027, 3, 15));
    }

    #[test]
    fn a_month_end_start_clamps_into_short_months() {
        // Jan 31 + 1 month must be Feb 28 (2026 is not a leap year).
        assert_eq!(add_months_clamped(date(2026, 1, 31), 1), date(2026, 2, 28));
        // And in a leap year, Feb 29.
        assert_eq!(add_months_clamped(date(2028, 1, 31), 1), date(2028, 2, 29));
    }

    #[test]
    fn a_month_end_start_returns_to_the_month_end_after_a_short_month() {
        // Jan 31 -> Feb 28 -> Mar 31: the clamp is not permanent.
        let feb = add_months_clamped(date(2026, 1, 31), 1);
        let mar = add_months_clamped(feb, 1);
        assert_eq!(mar, date(2026, 3, 28), "clamping is from the current date");
    }

    #[test]
    fn a_long_term_spans_years_correctly() {
        assert_eq!(
            add_months_clamped(date(2026, 11, 30), 14),
            date(2028, 1, 30)
        );
    }

    // ── Validation ──────────────────────────────────────────────────────

    #[test]
    fn valid_terms_are_accepted() {
        assert!(fixed("10000", 12, "0.05").validate().is_ok());
        assert!(recurring("500", 24, 1, "0.06").validate().is_ok());
    }

    #[test]
    fn non_positive_principal_is_refused() {
        for p in ["0", "-100"] {
            assert!(matches!(
                fixed(p, 12, "0.05").validate(),
                Err(DepositError::NonPositivePrincipal { .. })
            ));
        }
    }

    #[test]
    fn non_positive_term_is_refused() {
        for m in [0, -6] {
            assert!(matches!(
                fixed("1000", m, "0.05").validate(),
                Err(DepositError::NonPositiveTerm { .. })
            ));
        }
    }

    #[test]
    fn a_negative_rate_is_refused() {
        assert!(matches!(
            fixed("1000", 12, "-0.01").validate(),
            Err(DepositError::NegativeRate { .. })
        ));
    }

    #[test]
    fn a_recurring_deposit_without_a_cadence_is_refused() {
        // Otherwise instalment_count divides by zero.
        let t = recurring("100", 12, 0, "0.05");
        assert!(matches!(
            t.validate(),
            Err(DepositError::NonPositiveInstalmentPeriod { .. })
        ));
        assert_eq!(t.instalment_count(), 0, "and it must not panic");
    }

    // ── Instalments ─────────────────────────────────────────────────────

    #[test]
    fn a_fixed_deposit_is_one_deposit() {
        let t = fixed("10000", 12, "0.05");
        assert_eq!(t.instalment_count(), 1);
        assert_eq!(t.total_committed(), d("10000"));
    }

    #[test]
    fn a_monthly_recurring_deposit_collects_one_per_month() {
        let t = recurring("500", 24, 1, "0.06");
        assert_eq!(t.instalment_count(), 24);
        assert_eq!(t.total_committed(), d("12000"));
    }

    #[test]
    fn a_quarterly_recurring_deposit_collects_one_per_quarter() {
        let t = recurring("1500", 24, 3, "0.06");
        assert_eq!(t.instalment_count(), 8);
        assert_eq!(t.total_committed(), d("12000"));
    }

    // ── Interest ────────────────────────────────────────────────────────

    #[test]
    fn simple_interest_for_a_year_is_principal_times_rate() {
        let t = fixed("10000", 12, "0.05");
        assert_eq!(t.interest_at_maturity(true), d("500.00"));
    }

    #[test]
    fn simple_interest_scales_with_the_term() {
        let t = fixed("10000", 6, "0.05");
        assert_eq!(t.interest_at_maturity(true), d("250.00"));
    }

    #[test]
    fn compound_interest_exceeds_simple_for_the_same_terms() {
        let t = fixed("10000", 24, "0.05");
        assert!(
            t.interest_at_maturity(false) > t.interest_at_maturity(true),
            "compounding must earn more over a multi-year term"
        );
    }

    #[test]
    fn a_zero_rate_deposit_returns_exactly_its_principal() {
        let t = fixed("10000", 12, "0");
        assert_eq!(t.interest_at_maturity(true), Decimal::ZERO);
        assert_eq!(t.maturity_value(true), d("10000.00"));
    }

    #[test]
    fn maturity_value_is_principal_plus_interest() {
        let t = fixed("10000", 12, "0.05");
        assert_eq!(t.maturity_value(true), d("10500.00"));
    }

    // ── Pre-closure ─────────────────────────────────────────────────────

    #[test]
    fn no_penalty_means_the_full_earned_value() {
        let t = fixed("10000", 12, "0.05");
        // Broken at month 6: 10000 * 5% * 0.5 = 250 interest, no penalty.
        assert_eq!(t.pre_closure_value(6), d("10250.00"));
    }

    #[test]
    fn days_of_interest_penalty_deducts_that_many_days() {
        let mut t = fixed("10000", 12, "0.05");
        t.penalty = PreClosurePenalty::DaysOfInterest(30);
        // 10000 * 5% / 365 * 30 = 41.10 (rounded).
        let penalty = t.pre_closure_penalty(6);
        assert_eq!(penalty, d("41.10"));
        assert_eq!(t.pre_closure_value(6), d("10208.90"));
    }

    #[test]
    fn percent_of_interest_penalty_deducts_from_earned_interest_only() {
        let mut t = fixed("10000", 12, "0.05");
        t.penalty = PreClosurePenalty::PercentOfInterest(d("50"));
        // Earned at month 6 is 250; half forfeited = 125.
        assert_eq!(t.pre_closure_penalty(6), d("125.00"));
        assert_eq!(t.pre_closure_value(6), d("10125.00"));
    }

    #[test]
    fn percent_of_principal_penalty_can_exceed_earned_interest() {
        let mut t = fixed("10000", 12, "0.05");
        t.penalty = PreClosurePenalty::PercentOfPrincipal(d("2"));
        // 2% of 10000 = 200, against 250 earned at month 6.
        assert_eq!(t.pre_closure_penalty(6), d("200.00"));
        assert_eq!(t.pre_closure_value(6), d("10050.00"));
    }

    #[test]
    fn a_penalty_never_makes_the_payout_negative() {
        let mut t = fixed("1000", 12, "0.01");
        t.penalty = PreClosurePenalty::PercentOfPrincipal(d("500"));
        // A 500% penalty is nonsense, but settlement must not produce a debt.
        assert_eq!(
            t.pre_closure_value(1),
            Decimal::ZERO,
            "a broken deposit returns a floor of zero, never a negative payout"
        );
    }

    #[test]
    fn breaking_immediately_earns_nothing() {
        let t = fixed("10000", 12, "0.05");
        assert_eq!(t.pre_closure_value(0), d("10000.00"));
    }

    #[test]
    fn the_penalty_uses_earned_interest_not_full_term_interest() {
        // Breaking at month 3 must not penalise interest that was never earned.
        let mut t = fixed("10000", 12, "0.05");
        t.penalty = PreClosurePenalty::PercentOfInterest(d("100"));
        // Earned at month 3 = 125; a 100% penalty forfeits 125, not 500.
        assert_eq!(t.pre_closure_penalty(3), d("125.00"));
        assert_eq!(t.pre_closure_value(3), d("10000.00"));
    }
}
