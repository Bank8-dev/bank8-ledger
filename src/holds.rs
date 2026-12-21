// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Deposit holds - reserving balance without moving it.
//!
//! A card authorisation, a pending cheque and a disputed transaction all share
//! one shape: money is still the customer's and still in the account, but it is
//! no longer theirs to spend. Modelling that with a posting would move the
//! money; modelling it in application memory would lose it on restart. A hold
//! is a row.
//!
//! This module is the arithmetic and the rules. The storage is `ledger.holds`;
//! the handlers read and write it, but every decision about whether a hold is
//! permitted lives here so it can be asserted without a database.

use rust_decimal::Decimal;

/// Why a hold could not be placed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldError {
    /// The amount was not positive.
    NonPositiveAmount { amount: Decimal },
    /// The account does not have enough available balance.
    InsufficientAvailable {
        requested: Decimal,
        available: Decimal,
    },
    /// The hold has already been released and cannot be released again.
    AlreadyReleased { hold_id: String },
    /// A release was attempted with no reason recorded.
    MissingReleaseReason,
}

impl std::fmt::Display for HoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonPositiveAmount { amount } => {
                write!(f, "hold amount must be positive, got {amount}")
            }
            Self::InsufficientAvailable {
                requested,
                available,
            } => write!(
                f,
                "cannot hold {requested}: only {available} is available (balance plus arranged facility less active holds)"
            ),
            Self::AlreadyReleased { hold_id } => {
                write!(f, "hold {hold_id} is already released")
            }
            Self::MissingReleaseReason => {
                write!(
                    f,
                    "a release must record why, or the hold cannot be audited"
                )
            }
        }
    }
}

impl std::error::Error for HoldError {}

/// A hold as the availability calculation sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHold {
    pub amount: Decimal,
}

/// What a customer can actually spend: the balance less everything held.
///
/// This is the number every "can I afford this" decision must use. Using the
/// raw balance is how an account gets spent twice - one authorisation holds the
/// money, another sees the full balance and approves on top of it.
///
/// The facility is zero here on purpose: a funding-place read asks what cash
/// can be moved, and an arranged credit facility is not cash to take.
pub fn available(balance: Decimal, active_holds: &[ActiveHold]) -> Decimal {
    available_with_facility(balance, Decimal::ZERO, active_holds)
}

/// What an account can reserve: its balance, plus the arranged facility a
/// credit engine has published against it, less everything held.
///
/// A collateral-backed credit line lets its customer's card hold against the
/// customer's repayment account, which holds no cash for the purchase. The
/// facility is the day's limit less what is drawn - published by the credit
/// engine, never computed here - so a hold against a zero-balance repayment
/// account is backed by the line's own headroom. Floored at zero: an over-held
/// account is available for nothing, never a negative amount.
pub fn available_with_facility(
    balance: Decimal,
    facility: Decimal,
    active_holds: &[ActiveHold],
) -> Decimal {
    let held: Decimal = active_holds.iter().map(|h| h.amount).sum();
    (balance + facility - held).max(Decimal::ZERO)
}

/// Whether a hold of `amount` may be placed against this account's own
/// balance.
pub fn check_hold(
    balance: Decimal,
    active_holds: &[ActiveHold],
    amount: Decimal,
) -> Result<Decimal, HoldError> {
    check_hold_with_facility(balance, Decimal::ZERO, active_holds, amount)
}

/// Whether a hold of `amount` may be placed against this account, backed by
/// its balance plus the arranged facility published for it.
pub fn check_hold_with_facility(
    balance: Decimal,
    facility: Decimal,
    active_holds: &[ActiveHold],
    amount: Decimal,
) -> Result<Decimal, HoldError> {
    if amount <= Decimal::ZERO {
        return Err(HoldError::NonPositiveAmount { amount });
    }
    let avail = available_with_facility(balance, facility, active_holds);
    if amount > avail {
        return Err(HoldError::InsufficientAvailable {
            requested: amount,
            available: avail,
        });
    }
    // The availability the caller may assert once the hold is placed.
    Ok(avail - amount)
}

/// Whether a hold may be released.
///
/// A release must record a reason. A released hold becomes history, and history
/// without a reason is not auditable - an operator cannot tell a customer why
/// their money was tied up.
pub fn check_release(already_released: bool, hold_id: &str, reason: &str) -> Result<(), HoldError> {
    if already_released {
        return Err(HoldError::AlreadyReleased {
            hold_id: hold_id.to_string(),
        });
    }
    if reason.trim().is_empty() {
        return Err(HoldError::MissingReleaseReason);
    }
    Ok(())
}

/// Whether a hold has expired at `now`.
///
/// An expiry of `None` never expires. An expired hold is treated as released by
/// the availability query, so a stale card authorisation stops tying up money
/// without needing a sweeper to have run.
pub fn is_expired(
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    matches!(expires_at, Some(at) if at <= now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal literal")
    }

    fn holds(amounts: &[&str]) -> Vec<ActiveHold> {
        amounts
            .iter()
            .map(|a| ActiveHold { amount: d(a) })
            .collect()
    }

    #[test]
    fn availability_is_the_balance_less_holds() {
        assert_eq!(available(d("1000"), &holds(&["200", "300"])), d("500"));
    }

    #[test]
    fn no_holds_means_the_whole_balance_is_available() {
        assert_eq!(available(d("1000"), &[]), d("1000"));
    }

    #[test]
    fn availability_never_goes_negative() {
        // An over-held account is available for nothing, not for a negative.
        assert_eq!(available(d("100"), &holds(&["500"])), Decimal::ZERO);
    }

    #[test]
    fn a_hold_within_availability_is_permitted() {
        let remaining = check_hold(d("1000"), &holds(&["300"]), d("500")).expect("permitted");
        assert_eq!(remaining, d("200"), "700 available less the new 500 hold");
    }

    #[test]
    fn a_hold_exactly_at_availability_is_permitted() {
        assert!(check_hold(d("1000"), &holds(&["300"]), d("700")).is_ok());
    }

    #[test]
    fn a_hold_over_availability_is_refused() {
        // This is the double-spend case: the balance looks sufficient but the
        // money is already held.
        let err = check_hold(d("1000"), &holds(&["900"]), d("200")).unwrap_err();
        match err {
            HoldError::InsufficientAvailable {
                requested,
                available,
            } => {
                assert_eq!(requested, d("200"));
                assert_eq!(available, d("100"));
            }
            other => panic!("expected InsufficientAvailable, got {other:?}"),
        }
    }

    #[test]
    fn a_non_positive_hold_is_refused() {
        for amount in ["0", "-1", "-0.01"] {
            assert!(matches!(
                check_hold(d("1000"), &[], d(amount)),
                Err(HoldError::NonPositiveAmount { .. })
            ));
        }
    }

    #[test]
    fn holds_accumulate_so_two_cannot_both_see_the_same_money() {
        // First hold takes 600 of 1000.
        check_hold(d("1000"), &[], d("600")).expect("first");
        // Second sees the first and is refused.
        assert!(check_hold(d("1000"), &holds(&["600"]), d("600")).is_err());
        // A smaller second is allowed.
        assert!(check_hold(d("1000"), &holds(&["600"]), d("400")).is_ok());
    }

    #[test]
    fn a_release_needs_a_reason() {
        assert_eq!(
            check_release(false, "h-1", "   "),
            Err(HoldError::MissingReleaseReason)
        );
        assert!(check_release(false, "h-1", "captured").is_ok());
    }

    #[test]
    fn a_hold_cannot_be_released_twice() {
        assert!(matches!(
            check_release(true, "h-1", "captured"),
            Err(HoldError::AlreadyReleased { .. })
        ));
    }

    #[test]
    fn an_expired_hold_is_expired_and_an_absent_expiry_never_is() {
        use chrono::{Duration, Utc};
        let now = Utc::now();
        assert!(is_expired(Some(now - Duration::seconds(1)), now));
        assert!(!is_expired(Some(now + Duration::hours(1)), now));
        assert!(!is_expired(None, now), "no expiry means no expiry");
    }

    #[test]
    fn releasing_a_hold_restores_availability() {
        let balance = d("1000");
        let held = holds(&["400"]);
        assert_eq!(available(balance, &held), d("600"));
        // After release the hold is no longer active.
        assert_eq!(available(balance, &[]), d("1000"));
    }

    #[test]
    fn a_facility_backs_a_hold_on_an_empty_account() {
        // A collateral-backed card holds against a repayment account that
        // holds no cash: the published facility is the day's headroom.
        assert_eq!(available_with_facility(d("0"), d("500"), &[]), d("500"));
        assert_eq!(
            check_hold_with_facility(d("0"), d("500"), &[], d("200")),
            Ok(d("300"))
        );
    }

    #[test]
    fn a_hold_beyond_the_facility_is_refused() {
        let refused = check_hold_with_facility(d("0"), d("500"), &[], d("600"));
        assert!(matches!(
            refused,
            Err(HoldError::InsufficientAvailable { .. })
        ));
    }

    #[test]
    fn the_facility_never_makes_availability_negative() {
        // Facility less than the active holds still reports zero, not a
        // negative, and a zero facility is the plain balance rule.
        assert_eq!(
            available_with_facility(d("0"), d("100"), &holds(&["250"])),
            Decimal::ZERO
        );
        assert_eq!(
            available_with_facility(d("0"), Decimal::ZERO, &holds(&["250"])),
            Decimal::ZERO
        );
    }
}
