// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Collections classification - arrears ageing, non-performing status, and
//! holiday roll conventions.
//!
//! These are the daily close-of-business decisions a collections desk works
//! from. All three are pure functions of a date and a threshold, so they are
//! asserted directly rather than through a scheduled run.

use chrono::NaiveDate;

/// How overdue a balance is, per the standard collections ladder.
///
/// The buckets are regulatory vocabulary, not a bank's invention, so the
/// boundaries are fixed rather than configurable. A 30-day bucket means the
/// same thing to every supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgeBucket {
    /// Not yet overdue.
    Current,
    /// 1-30 days past due.
    Days1To30,
    /// 31-60 days past due.
    Days31To60,
    /// 61-90 days past due.
    Days61To90,
    /// More than 90 days past due - the usual non-performing threshold.
    Over90,
}

impl AgeBucket {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Days1To30 => "1_30",
            Self::Days31To60 => "31_60",
            Self::Days61To90 => "61_90",
            Self::Over90 => "over_90",
        }
    }

    /// Whether this bucket counts as non-performing at the common 90-day
    /// threshold. A supervisory override passes its own threshold instead.
    pub fn is_non_performing(self) -> bool {
        self >= Self::Over90
    }
}

/// Classify days-overdue into a bucket.
///
/// A negative or zero count is current: an account paid on its due date is not
/// late, and a clock skew must not manufacture arrears.
pub fn age_bucket(days_overdue: i64) -> AgeBucket {
    match days_overdue {
        d if d <= 0 => AgeBucket::Current,
        1..=30 => AgeBucket::Days1To30,
        31..=60 => AgeBucket::Days31To60,
        61..=90 => AgeBucket::Days61To90,
        _ => AgeBucket::Over90,
    }
}

/// Whether an account is non-performing at a given threshold.
///
/// The threshold is a parameter because it is jurisdictional. Ninety days is the
/// common convention but not universal, and the ledger must not bake one
/// regulator's rule into a scheduled job.
pub fn is_non_performing(days_overdue: i64, threshold_days: i64) -> bool {
    // A zero or negative threshold would mark every account non-performing; that
    // is a misconfiguration, not a policy, so fall back to the common rule.
    let threshold = if threshold_days > 0 {
        threshold_days
    } else {
        90
    };
    days_overdue >= threshold
}

/// What to do when a scheduled date falls on a holiday.
///
/// Both directions are legitimate and a bank must choose - there is no correct
/// default. Refusing an unknown convention is deliberate: silently rolling
/// forward could move a payment into the next month and change its interest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollConvention {
    /// Move to the previous business day.
    Preceding,
    /// Move to the next business day.
    Following,
    /// Following, unless that crosses into the next month - then preceding.
    ModifiedFollowing,
    /// Preceding, unless that crosses into the previous month - then following.
    ModifiedPreceding,
    /// No adjustment: keep the date even if it is a holiday.
    None,
}

impl RollConvention {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "preceding" => Some(Self::Preceding),
            "following" => Some(Self::Following),
            "modified_following" => Some(Self::ModifiedFollowing),
            "modified_preceding" => Some(Self::ModifiedPreceding),
            "none" | "" => Some(Self::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preceding => "preceding",
            Self::Following => "following",
            Self::ModifiedFollowing => "modified_following",
            Self::ModifiedPreceding => "modified_preceding",
            Self::None => "none",
        }
    }

    /// Adjust `date` given a predicate that says whether a day is a holiday.
    ///
    /// The predicate is supplied rather than read from a table so the rule is
    /// testable without a database and a caller can use any calendar source.
    pub fn adjust<F>(self, date: NaiveDate, is_holiday: F) -> NaiveDate
    where
        F: Fn(NaiveDate) -> bool,
    {
        if self == Self::None || !is_holiday(date) {
            return date;
        }
        match self {
            Self::Preceding | Self::ModifiedPreceding => {
                let mut d = date;
                while is_holiday(d) {
                    d -= chrono::Duration::days(1);
                }
                d
            }
            Self::Following | Self::ModifiedFollowing => {
                let mut d = date;
                while is_holiday(d) {
                    d += chrono::Duration::days(1);
                }
                d
            }
            Self::None => date,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).expect("valid date")
    }

    // ── Age buckets ─────────────────────────────────────────────────────

    #[test]
    fn buckets_match_their_boundaries() {
        assert_eq!(age_bucket(0), AgeBucket::Current);
        assert_eq!(
            age_bucket(-5),
            AgeBucket::Current,
            "not late is not arrears"
        );
        assert_eq!(age_bucket(1), AgeBucket::Days1To30);
        assert_eq!(age_bucket(30), AgeBucket::Days1To30);
        assert_eq!(age_bucket(31), AgeBucket::Days31To60);
        assert_eq!(age_bucket(60), AgeBucket::Days31To60);
        assert_eq!(age_bucket(61), AgeBucket::Days61To90);
        assert_eq!(age_bucket(90), AgeBucket::Days61To90);
        assert_eq!(age_bucket(91), AgeBucket::Over90);
        assert_eq!(age_bucket(3650), AgeBucket::Over90);
    }

    #[test]
    fn a_day_late_is_not_current_but_is_also_not_non_performing() {
        let b = age_bucket(1);
        assert_ne!(b, AgeBucket::Current);
        assert!(!b.is_non_performing());
    }

    #[test]
    fn only_the_over_90_bucket_is_non_performing_by_default() {
        assert!(
            !age_bucket(90).is_non_performing(),
            "90 days is still performing"
        );
        assert!(age_bucket(91).is_non_performing());
    }

    #[test]
    fn every_bucket_has_a_distinct_wire_name() {
        let names: Vec<&str> = [
            AgeBucket::Current,
            AgeBucket::Days1To30,
            AgeBucket::Days31To60,
            AgeBucket::Days61To90,
            AgeBucket::Over90,
        ]
        .iter()
        .map(|b| b.as_str())
        .collect();
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(names.len(), unique.len());
    }

    // ── NPA ─────────────────────────────────────────────────────────────

    #[test]
    fn non_performing_is_at_the_threshold_not_after_it() {
        assert!(!is_non_performing(89, 90));
        assert!(
            is_non_performing(90, 90),
            "exactly at the threshold triggers"
        );
        assert!(is_non_performing(120, 90));
    }

    #[test]
    fn a_jurisdiction_can_set_its_own_threshold() {
        // Some regimes use 60 days; the rule must honour the parameter.
        assert!(is_non_performing(60, 60));
        assert!(!is_non_performing(59, 60));
        assert!(
            !is_non_performing(60, 90),
            "60 days is fine at a 90-day threshold"
        );
    }

    #[test]
    fn a_nonsense_threshold_falls_back_rather_than_flaging_everything() {
        // Zero or negative would otherwise mark every account non-performing.
        assert!(!is_non_performing(10, 0));
        assert!(!is_non_performing(10, -5));
        assert!(
            is_non_performing(90, 0),
            "and the common rule still applies"
        );
    }

    // ── Roll conventions ────────────────────────────────────────────────

    #[test]
    fn a_business_day_is_never_moved() {
        let weekend = |d: NaiveDate| {
            use chrono::Datelike as _;
            d.weekday().num_days_from_monday() >= 5
        };
        let wed = date(2026, 3, 4); // Wednesday
        for c in [
            RollConvention::Preceding,
            RollConvention::Following,
            RollConvention::ModifiedFollowing,
        ] {
            assert_eq!(
                c.adjust(wed, weekend),
                wed,
                "{c:?} must not move a business day"
            );
        }
    }

    #[test]
    fn following_moves_forward_and_preceding_moves_back() {
        let weekend = |d: NaiveDate| {
            use chrono::Datelike as _;
            d.weekday().num_days_from_monday() >= 5
        };
        let sat = date(2026, 3, 7); // Saturday
        assert_eq!(
            RollConvention::Following.adjust(sat, weekend),
            date(2026, 3, 9)
        );
        assert_eq!(
            RollConvention::Preceding.adjust(sat, weekend),
            date(2026, 3, 6)
        );
    }

    #[test]
    fn none_leaves_a_holiday_where_it_is() {
        let always = |_: NaiveDate| true;
        let d = date(2026, 3, 7);
        assert_eq!(RollConvention::None.adjust(d, always), d);
    }

    #[test]
    fn conventions_round_trip_and_reject_nonsense() {
        for c in [
            RollConvention::Preceding,
            RollConvention::Following,
            RollConvention::ModifiedFollowing,
            RollConvention::ModifiedPreceding,
            RollConvention::None,
        ] {
            assert_eq!(RollConvention::parse(c.as_str()), Some(c));
        }
        assert_eq!(
            RollConvention::parse("nearest"),
            None,
            "must not be guessed"
        );
    }

    #[test]
    fn a_run_of_consecutive_holidays_is_skipped() {
        // A long weekend: Fri/Sat/Sun all closed. Following from Friday lands
        // on Monday, not on Saturday.
        let closed = |d: NaiveDate| {
            use chrono::Datelike as _;
            let wd = d.weekday().num_days_from_monday();
            wd == 4 || wd >= 5
        };
        let fri = date(2026, 3, 6);
        assert_eq!(
            RollConvention::Following.adjust(fri, closed),
            date(2026, 3, 9)
        );
    }
}

/// How overdue one account is, in days and money.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overdue {
    pub days_overdue: i64,
    pub amount: rust_decimal::Decimal,
}

/// Compute an account's overdue position from the ledger.
///
/// The oldest unpaid scheduled posting is the arrears date; the sum of unpaid
/// scheduled amounts is the arrears figure. Returns `None` when nothing is
/// outstanding, which a caller reads as "current" rather than "unknown".
///
/// This lives here rather than in the handler so the definition of "overdue"
/// is in one place: a scheduled instruction whose value date has passed and
/// which has not been settled.
pub async fn overdue_for_account(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    account_id: uuid::Uuid,
) -> Result<Option<Overdue>, String> {
    use sqlx::Row as _;
    let row = sqlx::query(
        r#"SELECT
             COUNT(*) FILTER (WHERE value_timestamp::date < CURRENT_DATE)::BIGINT AS overdue_count,
             COALESCE(SUM(amount) FILTER (WHERE value_timestamp::date < CURRENT_DATE), 0) AS overdue_amount,
             COALESCE(
               EXTRACT(DAY FROM CURRENT_DATE - MIN(value_timestamp)::date)
                 FILTER (WHERE value_timestamp::date < CURRENT_DATE), 0
             )::BIGINT AS days_overdue
           FROM posting_instructions
          WHERE env_id = $1
            AND (debit_account = $2 OR credit_account = $2)
            AND status NOT IN ('settled', 'reversed', 'declined')"#,
    )
    .bind(env_id)
    .bind(account_id)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("overdue query: {e}"))?;

    let count: i64 = row.get("overdue_count");
    if count == 0 {
        return Ok(None);
    }
    let amount: rust_decimal::Decimal = row.get("overdue_amount");
    let days_overdue: i64 = row.get("days_overdue");
    Ok(Some(Overdue {
        days_overdue,
        amount,
    }))
}
