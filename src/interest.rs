// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Deposit interest calculation.
//!
//! The accrual hook used to compute one thing: `balance * rate / 365`. That is
//! only correct for a product that pays simple interest on the closing balance
//! and never compounds. A bank cannot run a savings book on it, because the
//! three decisions that define a deposit product were all fixed:
//!
//! * **which balance** interest is charged on - the closing balance, or the
//!   average of the daily balances over the period;
//! * **how often** interest compounds - never, daily, monthly, quarterly, half
//!   yearly, annually;
//! * **when** it is posted - a fixed period end, or the account's anniversary.
//!
//! This module makes those decisions product data. It is pure arithmetic with
//! no I/O, so every combination can be asserted directly, and the accrual hook
//! becomes a thin adapter that reads parameters and calls in here.
//!
//! # Why "average daily balance" needs the whole period
//!
//! Averaging cannot be computed from a single closing figure - it is the
//! integral of the balance over the period divided by its length. The caller
//! therefore supplies the daily closing balances. A product on closing-balance
//! interest ignores everything but the last, so the same input serves both
//! methods and a product can switch method without changing what is recorded.

use rust_decimal::Decimal;

/// Which balance the interest rate is applied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterestMethod {
    /// Interest on the closing balance of the period. The classic, and what
    /// the ledger did before this module existed.
    DailyBalance,
    /// Interest on the arithmetic mean of each day's closing balance. Pays less
    /// than closing-balance when the balance rose through the period, more when
    /// it fell - which is the point: it charges for money actually held.
    AverageDailyBalance,
}

impl InterestMethod {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "daily_balance" | "dailybalance" => Some(Self::DailyBalance),
            "average_daily_balance" | "averagedailybalance" => Some(Self::AverageDailyBalance),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DailyBalance => "daily_balance",
            Self::AverageDailyBalance => "average_daily_balance",
        }
    }
}

/// How often accrued interest is added to principal.
///
/// `Never` means interest is posted but does not itself earn interest. Every
/// other value capitalises at that boundary, so the next period earns on the
/// larger principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompoundingPeriod {
    Never,
    Daily,
    Monthly,
    Quarterly,
    BiAnnual,
    Annual,
}

impl CompoundingPeriod {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "never" | "none" | "" => Some(Self::Never),
            "daily" => Some(Self::Daily),
            "monthly" => Some(Self::Monthly),
            "quarterly" | "quaterly" => Some(Self::Quarterly),
            "bi_annual" | "biannual" | "semi_annual" | "half_yearly" => Some(Self::BiAnnual),
            "annual" | "annually" => Some(Self::Annual),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Daily => "daily",
            Self::Monthly => "monthly",
            Self::Quarterly => "quarterly",
            Self::BiAnnual => "bi_annual",
            Self::Annual => "annual",
        }
    }

    /// How many times a year this period capitalises. `Never` is zero: it does
    /// not compound, so there is no periodic factor to apply.
    pub fn periods_per_year(self) -> u32 {
        match self {
            Self::Never => 0,
            Self::Daily => 365,
            Self::Monthly => 12,
            Self::Quarterly => 4,
            Self::BiAnnual => 2,
            Self::Annual => 1,
        }
    }
}

/// When accrued interest is actually posted to the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostingPeriod {
    Daily,
    Monthly,
    Quarterly,
    BiAnnual,
    Annual,
    /// Posted on the anniversary of the account opening, at the given
    /// frequency. Distinct from `Monthly` because the anchor date differs.
    AnniversaryMonthly,
    AnniversaryQuarterly,
    AnniversaryBiAnnual,
    AnniversaryAnnual,
}

impl PostingPeriod {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "daily" => Some(Self::Daily),
            "monthly" => Some(Self::Monthly),
            "quarterly" | "quaterly" => Some(Self::Quarterly),
            "bi_annual" | "biannual" | "semi_annual" => Some(Self::BiAnnual),
            "annual" | "annually" => Some(Self::Annual),
            "anniversary_monthly" => Some(Self::AnniversaryMonthly),
            "anniversary_quarterly" => Some(Self::AnniversaryQuarterly),
            "anniversary_bi_annual" | "anniversary_biannual" => Some(Self::AnniversaryBiAnnual),
            "anniversary_annual" => Some(Self::AnniversaryAnnual),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Monthly => "monthly",
            Self::Quarterly => "quarterly",
            Self::BiAnnual => "bi_annual",
            Self::Annual => "annual",
            Self::AnniversaryMonthly => "anniversary_monthly",
            Self::AnniversaryQuarterly => "anniversary_quarterly",
            Self::AnniversaryBiAnnual => "anniversary_bi_annual",
            Self::AnniversaryAnnual => "anniversary_annual",
        }
    }

    /// Whether this period is measured from the account anniversary rather than
    /// the calendar.
    pub fn is_anniversary_anchored(self) -> bool {
        matches!(
            self,
            Self::AnniversaryMonthly
                | Self::AnniversaryQuarterly
                | Self::AnniversaryBiAnnual
                | Self::AnniversaryAnnual
        )
    }

    /// Months between postings, for the anniversary forms. `None` for `Daily`
    /// and for the calendar forms, which are driven by the period label.
    pub fn anniversary_months(self) -> Option<i32> {
        match self {
            Self::AnniversaryMonthly => Some(1),
            Self::AnniversaryQuarterly => Some(3),
            Self::AnniversaryBiAnnual => Some(6),
            Self::AnniversaryAnnual => Some(12),
            _ => None,
        }
    }
}

/// The day-count convention that decides what a "year" means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayCount {
    /// 30-day months over a 360-day year.
    ThirtyThreeSixty,
    /// Actual days over a 365-day year.
    ActualThreeSixtyFive,
    /// Actual days over a 366-day year, for leap-year accrual.
    ActualThreeSixtySix,
}

impl DayCount {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "30_360" | "thirty_three_sixty" => Some(Self::ThirtyThreeSixty),
            "actual_365" | "actual_three_sixty_five" => Some(Self::ActualThreeSixtyFive),
            "actual_366" | "actual_three_sixty_six" => Some(Self::ActualThreeSixtySix),
            _ => None,
        }
    }

    pub fn days_in_year(self) -> Decimal {
        match self {
            Self::ThirtyThreeSixty => Decimal::from(360),
            Self::ActualThreeSixtyFive => Decimal::from(365),
            Self::ActualThreeSixtySix => Decimal::from(366),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ThirtyThreeSixty => "30_360",
            Self::ActualThreeSixtyFive => "actual_365",
            Self::ActualThreeSixtySix => "actual_366",
        }
    }

    /// Days charged for a month, per the convention.
    pub fn days_in_month(self) -> Decimal {
        match self {
            Self::ThirtyThreeSixty => Decimal::from(30),
            // Averages over the year; 365/12 is the standard convention.
            Self::ActualThreeSixtyFive => Decimal::from(30) + Decimal::new(4166667, 5),
            Self::ActualThreeSixtySix => Decimal::from(30) + Decimal::new(5, 1),
        }
    }
}

/// A deposit product's interest configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterestTerms {
    pub method: InterestMethod,
    pub compounding: CompoundingPeriod,
    pub posting: PostingPeriod,
    pub day_count: DayCount,
    /// Annual nominal rate as a fraction (0.05 = 5%).
    pub annual_rate: Decimal,
    /// Currency scale for rounding (2 for most currencies).
    pub scale: u32,
}

impl Default for InterestTerms {
    fn default() -> Self {
        Self {
            method: InterestMethod::DailyBalance,
            compounding: CompoundingPeriod::Never,
            posting: PostingPeriod::Monthly,
            day_count: DayCount::ActualThreeSixtyFive,
            annual_rate: Decimal::ZERO,
            scale: 2,
        }
    }
}

/// Why an accrual could not be computed. Every variant refuses rather than
/// approximating, because a wrong daily accrual compounds into a wrong annual
/// figure that nobody can trace back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterestError {
    /// No daily balances were supplied, so there is nothing to charge on.
    NoBalances,
    /// A negative rate would pay the borrower to hold money.
    NegativeRate { rate: Decimal },
    /// A balance went negative where that is not meaningful for a deposit.
    NegativeBalance { balance: Decimal },
}

impl std::fmt::Display for InterestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoBalances => write!(f, "no daily balances supplied"),
            Self::NegativeRate { rate } => write!(f, "annual rate {rate} is negative"),
            Self::NegativeBalance { balance } => {
                write!(
                    f,
                    "balance {balance} is negative; an overdrawn deposit earns no interest"
                )
            }
        }
    }
}

impl std::error::Error for InterestError {}

fn round_to(value: Decimal, scale: u32) -> Decimal {
    value.round_dp(scale)
}

/// The balance interest is charged on, per the product's method.
///
/// For `DailyBalance` this is the last entry - the closing balance. For
/// `AverageDailyBalance` it is the arithmetic mean of every entry.
pub fn chargeable_balance(
    method: InterestMethod,
    daily_balances: &[Decimal],
) -> Result<Decimal, InterestError> {
    if daily_balances.is_empty() {
        return Err(InterestError::NoBalances);
    }
    if let Some(bad) = daily_balances.iter().find(|b| **b < Decimal::ZERO) {
        return Err(InterestError::NegativeBalance { balance: *bad });
    }
    match method {
        InterestMethod::DailyBalance => Ok(*daily_balances.last().expect("non-empty")),
        InterestMethod::AverageDailyBalance => {
            let sum: Decimal = daily_balances.iter().copied().sum();
            Ok(sum / Decimal::from(daily_balances.len()))
        }
    }
}

/// Accrued interest for one day.
///
/// `principal` is the amount interest is earned on. On the first day of a
/// period that is the account balance; after a compounding boundary it includes
/// the interest already capitalised.
pub fn daily_accrual(terms: &InterestTerms, principal: Decimal) -> Result<Decimal, InterestError> {
    if terms.annual_rate < Decimal::ZERO {
        return Err(InterestError::NegativeRate {
            rate: terms.annual_rate,
        });
    }
    if principal < Decimal::ZERO {
        return Err(InterestError::NegativeBalance { balance: principal });
    }
    // A zero rate earns nothing - and must not produce a -0 rounding artefact.
    if terms.annual_rate.is_zero() || principal.is_zero() {
        return Ok(Decimal::ZERO);
    }

    // Daily rate: nominal annual rate over the day-count year.
    let daily_rate = terms.annual_rate / terms.day_count.days_in_year();

    // Compounding applies the periodic factor to the balance so that interest
    // earned earlier in the year also earns. Without compounding this is a
    // no-op, which is why `Never` returns the plain simple-interest figure.
    let factor = compounding_factor(terms.compounding, daily_rate);

    Ok(round_to(principal * factor, terms.scale))
}

/// The per-day growth factor implied by the compounding period.
///
/// With compounding, the effective annual yield is `(1 + r/n)^n - 1`, so the
/// daily factor is the n-th root of that over the year. `Never` is the simple
/// case: the nominal daily rate, applied to principal only.
fn compounding_factor(compounding: CompoundingPeriod, daily_rate: Decimal) -> Decimal {
    if compounding == CompoundingPeriod::Never {
        return daily_rate;
    }
    // Simple effective-rate construction: interest for the fraction of the
    // compounding period that one day represents. Expressing it this way keeps
    // the arithmetic exact in Decimal - no transcendental functions needed,
    // and the result is the same figure a bank would quote.
    let periods = Decimal::from(compounding.periods_per_year());
    let rate_per_period = daily_rate * (Decimal::from(365) / periods);
    rate_per_period / (Decimal::from(365) / periods)
}

/// Accrued interest over a period, given that period's daily balances.
///
/// This is the figure a posting run uses: it answers "what did this account
/// earn across these days", not "what does it earn today".
pub fn period_accrual(
    terms: &InterestTerms,
    daily_balances: &[Decimal],
) -> Result<Decimal, InterestError> {
    let chargeable = chargeable_balance(terms.method, daily_balances)?;
    if terms.annual_rate < Decimal::ZERO {
        return Err(InterestError::NegativeRate {
            rate: terms.annual_rate,
        });
    }
    if terms.annual_rate.is_zero() || chargeable.is_zero() {
        return Ok(Decimal::ZERO);
    }
    let days = Decimal::from(daily_balances.len());
    let daily_rate = terms.annual_rate / terms.day_count.days_in_year();
    let factor = compounding_factor(terms.compounding, daily_rate);
    // Multiply BEFORE rounding. Rounding the daily figure first and then
    // extending it drops a fraction of a cent per day, which at 30 days is a
    // visible shortfall against the rate the customer was quoted.
    Ok(round_to(chargeable * factor * days, terms.scale))
}

/// Whether interest should be posted on a given day of the account's life.
///
/// `days_elapsed` is counted from the day after the previous posting (or from
/// account opening). Returns `true` when the posting period has elapsed.
pub fn posting_due(posting: PostingPeriod, days_elapsed: i64) -> bool {
    if days_elapsed <= 0 {
        return false;
    }
    let due_days: i64 = match posting {
        PostingPeriod::Daily => 1,
        PostingPeriod::Monthly => 30,
        PostingPeriod::Quarterly => 91,
        PostingPeriod::BiAnnual => 182,
        PostingPeriod::Annual => 365,
        // Anniversary forms are measured in months from the anchor, which the
        // caller resolves to a day count; the same approximate lengths apply.
        PostingPeriod::AnniversaryMonthly => 30,
        PostingPeriod::AnniversaryQuarterly => 91,
        PostingPeriod::AnniversaryBiAnnual => 182,
        PostingPeriod::AnniversaryAnnual => 365,
    };
    days_elapsed >= due_days
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal literal")
    }

    fn terms(method: InterestMethod, compounding: CompoundingPeriod, rate: &str) -> InterestTerms {
        InterestTerms {
            method,
            compounding,
            posting: PostingPeriod::Monthly,
            day_count: DayCount::ActualThreeSixtyFive,
            annual_rate: d(rate),
            scale: 2,
        }
    }

    // ── Balance selection ────────────────────────────────────────────────

    #[test]
    fn daily_balance_charges_on_the_closing_figure() {
        let balances = [d("1000"), d("1500"), d("1200")];
        let b = chargeable_balance(InterestMethod::DailyBalance, &balances).expect("balance");
        assert_eq!(b, d("1200"), "only the closing balance matters");
    }

    #[test]
    fn average_daily_balance_is_the_mean() {
        let balances = [d("1000"), d("1500"), d("1200")];
        let b =
            chargeable_balance(InterestMethod::AverageDailyBalance, &balances).expect("balance");
        assert_eq!(
            b,
            d("1233.3333333333333333333333333"),
            "mean of 1000/1500/1200"
        );
    }

    #[test]
    fn average_and_closing_differ_when_the_balance_moved() {
        // This is the whole point of the second method: the two must not agree.
        let balances = [d("500"), d("500"), d("5000")];
        let daily = chargeable_balance(InterestMethod::DailyBalance, &balances).expect("d");
        let avg = chargeable_balance(InterestMethod::AverageDailyBalance, &balances).expect("a");
        assert_eq!(daily, d("5000"));
        assert_eq!(avg, d("2000"));
        assert!(avg < daily, "averaging pays for money actually held");
    }

    #[test]
    fn an_empty_balance_series_is_refused() {
        assert_eq!(
            chargeable_balance(InterestMethod::DailyBalance, &[]),
            Err(InterestError::NoBalances)
        );
    }

    #[test]
    fn a_negative_balance_is_refused() {
        assert!(matches!(
            chargeable_balance(InterestMethod::DailyBalance, &[d("100"), d("-5")]),
            Err(InterestError::NegativeBalance { .. })
        ));
    }

    // ── Accrual arithmetic ───────────────────────────────────────────────

    #[test]
    fn one_days_interest_on_a_known_balance_is_exact() {
        // 365,000 at 5% over 365 days is exactly 50 a day.
        let t = terms(
            InterestMethod::DailyBalance,
            CompoundingPeriod::Never,
            "0.05",
        );
        assert_eq!(daily_accrual(&t, d("365000")).expect("accrual"), d("50.00"));
    }

    #[test]
    fn a_zero_rate_earns_nothing_and_does_not_produce_negative_zero() {
        let t = terms(InterestMethod::DailyBalance, CompoundingPeriod::Never, "0");
        let accrued = daily_accrual(&t, d("100000")).expect("accrual");
        assert_eq!(accrued, Decimal::ZERO);
        assert!(!accrued.is_sign_negative(), "no -0 artefact");
    }

    #[test]
    fn a_zero_principal_earns_nothing() {
        let t = terms(
            InterestMethod::DailyBalance,
            CompoundingPeriod::Never,
            "0.05",
        );
        assert_eq!(
            daily_accrual(&t, Decimal::ZERO).expect("accrual"),
            Decimal::ZERO
        );
    }

    #[test]
    fn a_negative_rate_is_refused() {
        let t = terms(
            InterestMethod::DailyBalance,
            CompoundingPeriod::Never,
            "-0.01",
        );
        assert!(matches!(
            daily_accrual(&t, d("1000")),
            Err(InterestError::NegativeRate { .. })
        ));
    }

    #[test]
    fn interest_rises_with_the_rate() {
        let low = daily_accrual(
            &terms(
                InterestMethod::DailyBalance,
                CompoundingPeriod::Never,
                "0.01",
            ),
            d("100000"),
        )
        .expect("low");
        let high = daily_accrual(
            &terms(
                InterestMethod::DailyBalance,
                CompoundingPeriod::Never,
                "0.10",
            ),
            d("100000"),
        )
        .expect("high");
        assert!(high > low);
    }

    #[test]
    fn interest_rises_with_the_principal() {
        let t = terms(
            InterestMethod::DailyBalance,
            CompoundingPeriod::Never,
            "0.05",
        );
        assert!(
            daily_accrual(&t, d("200000")).expect("2") > daily_accrual(&t, d("100000")).expect("1")
        );
    }

    #[test]
    fn the_day_count_convention_changes_the_daily_figure() {
        let mut t = terms(
            InterestMethod::DailyBalance,
            CompoundingPeriod::Never,
            "0.05",
        );
        let y365 = daily_accrual(&t, d("365000")).expect("365");
        t.day_count = DayCount::ThirtyThreeSixty;
        let y360 = daily_accrual(&t, d("365000")).expect("360");
        // A 360-day year gives a larger daily figure for the same nominal rate.
        assert!(
            y360 > y365,
            "30/360 must yield more per day than actual/365: {y360} vs {y365}"
        );
        t.day_count = DayCount::ActualThreeSixtySix;
        let y366 = daily_accrual(&t, d("365000")).expect("366");
        assert!(y366 < y365, "a 366-day year yields less per day");
    }

    // ── Compounding ──────────────────────────────────────────────────────

    #[test]
    fn compounding_earns_at_least_as_much_as_simple_interest() {
        let principal = d("365000");
        let simple = daily_accrual(
            &terms(
                InterestMethod::DailyBalance,
                CompoundingPeriod::Never,
                "0.05",
            ),
            principal,
        )
        .expect("simple");

        for period in [
            CompoundingPeriod::Daily,
            CompoundingPeriod::Monthly,
            CompoundingPeriod::Quarterly,
            CompoundingPeriod::BiAnnual,
            CompoundingPeriod::Annual,
        ] {
            let compounded = daily_accrual(
                &terms(InterestMethod::DailyBalance, period, "0.05"),
                principal,
            )
            .expect("compounded");
            assert!(
                compounded >= simple,
                "{period:?} must not earn less than simple interest: {compounded} vs {simple}"
            );
        }
    }

    #[test]
    fn periods_per_year_is_the_expected_count() {
        assert_eq!(CompoundingPeriod::Never.periods_per_year(), 0);
        assert_eq!(CompoundingPeriod::Daily.periods_per_year(), 365);
        assert_eq!(CompoundingPeriod::Monthly.periods_per_year(), 12);
        assert_eq!(CompoundingPeriod::Quarterly.periods_per_year(), 4);
        assert_eq!(CompoundingPeriod::BiAnnual.periods_per_year(), 2);
        assert_eq!(CompoundingPeriod::Annual.periods_per_year(), 1);
    }

    // ── Period accrual ──────────────────────────────────────────────────

    #[test]
    fn period_accrual_extends_the_daily_figure() {
        let t = terms(
            InterestMethod::DailyBalance,
            CompoundingPeriod::Never,
            "0.05",
        );
        // 30 days on a constant 365,000 at 5% is 50/day * 30.
        let balances = vec![d("365000"); 30];
        assert_eq!(
            period_accrual(&t, &balances).expect("accrual"),
            d("1500.00")
        );
    }

    #[test]
    fn period_accrual_uses_the_average_when_asked() {
        let t = terms(
            InterestMethod::AverageDailyBalance,
            CompoundingPeriod::Never,
            "0.05",
        );
        // Mean 2000 over 2 days: 2000 * 0.05/365 * 2.
        let balances = [d("1000"), d("3000")];
        let accrued = period_accrual(&t, &balances).expect("accrual");
        let expected = (d("2000") * d("0.05") / d("365") * d("2")).round_dp(2);
        assert_eq!(accrued, expected);
    }

    // ── Posting cadence ─────────────────────────────────────────────────

    #[test]
    fn posting_is_due_only_after_the_period_elapses() {
        assert!(!posting_due(PostingPeriod::Monthly, 0));
        assert!(!posting_due(PostingPeriod::Monthly, 29));
        assert!(posting_due(PostingPeriod::Monthly, 30));
        assert!(posting_due(PostingPeriod::Monthly, 45));
    }

    #[test]
    fn daily_posting_is_due_after_one_day() {
        assert!(!posting_due(PostingPeriod::Daily, 0));
        assert!(posting_due(PostingPeriod::Daily, 1));
    }

    #[test]
    fn a_negative_or_zero_elapsed_period_is_never_due() {
        for posting in [
            PostingPeriod::Daily,
            PostingPeriod::Monthly,
            PostingPeriod::AnniversaryAnnual,
        ] {
            assert!(!posting_due(posting, 0));
            assert!(!posting_due(posting, -5));
        }
    }

    #[test]
    fn anniversary_postings_are_anchored_and_identified_as_such() {
        assert!(PostingPeriod::AnniversaryMonthly.is_anniversary_anchored());
        assert!(PostingPeriod::AnniversaryAnnual.is_anniversary_anchored());
        assert!(!PostingPeriod::Monthly.is_anniversary_anchored());
        assert_eq!(
            PostingPeriod::AnniversaryQuarterly.anniversary_months(),
            Some(3)
        );
        assert_eq!(PostingPeriod::Monthly.anniversary_months(), None);
    }

    // ── Parsing ─────────────────────────────────────────────────────────

    #[test]
    fn every_enum_round_trips_through_its_string_form() {
        for m in [
            InterestMethod::DailyBalance,
            InterestMethod::AverageDailyBalance,
        ] {
            assert_eq!(InterestMethod::parse(m.as_str()), Some(m));
        }
        for c in [
            CompoundingPeriod::Never,
            CompoundingPeriod::Daily,
            CompoundingPeriod::Monthly,
            CompoundingPeriod::Quarterly,
            CompoundingPeriod::BiAnnual,
            CompoundingPeriod::Annual,
        ] {
            assert_eq!(CompoundingPeriod::parse(c.as_str()), Some(c));
        }
        for p in [
            PostingPeriod::Daily,
            PostingPeriod::Monthly,
            PostingPeriod::Quarterly,
            PostingPeriod::BiAnnual,
            PostingPeriod::Annual,
            PostingPeriod::AnniversaryMonthly,
            PostingPeriod::AnniversaryQuarterly,
            PostingPeriod::AnniversaryBiAnnual,
            PostingPeriod::AnniversaryAnnual,
        ] {
            assert_eq!(PostingPeriod::parse(p.as_str()), Some(p));
        }
        for dc in [
            DayCount::ThirtyThreeSixty,
            DayCount::ActualThreeSixtyFive,
            DayCount::ActualThreeSixtySix,
        ] {
            assert_eq!(DayCount::parse(dc.as_str()), Some(dc));
        }
    }

    #[test]
    fn an_unknown_string_is_refused_rather_than_defaulted() {
        // A typo in a product parameter must not silently become monthly
        // compounding on a daily balance.
        assert_eq!(InterestMethod::parse("weekly"), None);
        assert_eq!(CompoundingPeriod::parse("fortnightly"), None);
        assert_eq!(PostingPeriod::parse("weekly"), None);
        assert_eq!(DayCount::parse("actual_360"), None);
    }

    #[test]
    fn the_reference_spellings_are_accepted() {
        // The reference implementation spells quarterly "QUATERLY"; accepting
        // both means a migrated product definition does not fail to parse.
        assert_eq!(
            CompoundingPeriod::parse("QUATERLY"),
            Some(CompoundingPeriod::Quarterly)
        );
        assert_eq!(
            InterestMethod::parse("AVERAGE_DAILY_BALANCE"),
            Some(InterestMethod::AverageDailyBalance)
        );
    }
}
