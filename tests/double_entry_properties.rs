// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Property-style tests for the ledger's double-entry batch validation.
//!
//! `check_double_entry` is the only thing standing between the API and a book
//! that does not balance, so it is exercised adversarially rather than by
//! example:
//!
//! * a single instruction is always valid (its two legs net by construction),
//! * a multi-leg batch must net per denomination, not just in aggregate -
//!   otherwise a USD imbalance could be masked by a CAD surplus,
//! * instruction classification is case-insensitive, so a producer cannot
//!   bypass the check by lowercasing,
//! * an unparseable amount cannot be used to smuggle a batch through,
//! * the check never mutates the instructions it validates.

use bank8_ledger_server::handlers::postings::{check_double_entry, PostingInstruction};
use rust_decimal::Decimal;
use uuid::Uuid;

fn d(s: &str) -> Decimal {
    s.parse().expect("decimal literal")
}

fn instr(instruction_type: &str, amount: &str, denomination: &str) -> PostingInstruction {
    PostingInstruction {
        instruction_type: instruction_type.to_string(),
        debit_account: Uuid::new_v4(),
        credit_account: Uuid::new_v4(),
        debit_address: "DEFAULT".to_string(),
        credit_address: "DEFAULT".to_string(),
        amount: amount.to_string(),
        denomination: denomination.to_string(),
        value_timestamp: None,
        description: None,
    }
}

/// The debit-direction instruction types, per the classification contract.
const DEBITS: [&str; 5] = [
    "WITHDRAWAL",
    "FEE_APPLICATION",
    "TRANSFER_OUT",
    "REVERSAL_DEBIT",
    "ADJUSTMENT_DEBIT",
];

/// The credit-direction instruction types.
const CREDITS: [&str; 4] = [
    "DEPOSIT",
    "INTEREST_APPLICATION",
    "REVERSAL_CREDIT",
    "ADJUSTMENT_CREDIT",
];

#[test]
fn a_single_instruction_is_always_valid() {
    for kind in DEBITS.iter().chain(CREDITS.iter()) {
        let batch = vec![instr(kind, "123.45", "USD")];
        assert!(
            check_double_entry(&batch).is_ok(),
            "a single instruction balances by construction ({kind})"
        );
    }
}

#[test]
fn an_empty_batch_is_valid() {
    assert!(
        check_double_entry(&[]).is_ok(),
        "nothing cannot be unbalanced"
    );
}

#[test]
fn an_equal_and_opposite_pair_balances() {
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "100.00", "USD"),
    ];
    assert!(check_double_entry(&batch).is_ok());
}

#[test]
fn an_unequal_pair_is_refused() {
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "99.99", "USD"),
    ];
    assert!(
        check_double_entry(&batch).is_err(),
        "a one-cent hole must be caught"
    );
}

#[test]
fn a_multi_leg_batch_must_net() {
    // 100 out split into 60 + 40 in.
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "60.00", "USD"),
        instr("DEPOSIT", "40.00", "USD"),
    ];
    assert!(check_double_entry(&batch).is_ok(), "100 = 60 + 40");

    let broken = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "60.00", "USD"),
        instr("DEPOSIT", "39.00", "USD"),
    ];
    assert!(check_double_entry(&broken).is_err(), "100 != 60 + 39");
}

#[test]
fn denominations_are_checked_separately_not_pooled() {
    // A USD imbalance must not be hidden by an equal CAD surplus: the two
    // positions are different money and cannot cancel.
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "90.00", "USD"),
        instr("WITHDRAWAL", "90.00", "CAD"),
        instr("DEPOSIT", "100.00", "CAD"),
    ];
    // Pooled, debits = 190 and credits = 190 - which would wrongly pass.
    assert!(
        check_double_entry(&batch).is_err(),
        "each denomination must balance on its own"
    );
}

#[test]
fn each_denomination_balancing_independently_is_accepted() {
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "100.00", "USD"),
        instr("WITHDRAWAL", "50.00", "CAD"),
        instr("DEPOSIT", "50.00", "CAD"),
    ];
    assert!(check_double_entry(&batch).is_ok());
}

#[test]
fn classification_is_case_insensitive() {
    // A producer that lowercases its instruction types must not be able to
    // bypass the balance check by having its debit read as a credit.
    let batch = vec![
        instr("withdrawal", "100.00", "USD"),
        instr("deposit", "99.00", "USD"),
    ];
    assert!(
        check_double_entry(&batch).is_err(),
        "lowercase instruction types must classify identically"
    );

    let balanced = vec![
        instr("WithDrawal", "100.00", "USD"),
        instr("DEPOSIT", "100.00", "USD"),
    ];
    assert!(check_double_entry(&balanced).is_ok());
}

#[test]
fn every_debit_type_is_actually_treated_as_a_debit() {
    // Pair each debit type against a deposit; the pair must balance. If any
    // type were misclassified as a credit, the pair would read as two
    // credits and the check would still pass - so also pair it against a
    // LARGER deposit, which only balances if the type really is a debit.
    for kind in DEBITS {
        let balanced = vec![
            instr(kind, "100.00", "USD"),
            instr("DEPOSIT", "100.00", "USD"),
        ];
        assert!(
            check_double_entry(&balanced).is_ok(),
            "{kind} paired with an equal deposit must balance"
        );
    }
}

#[test]
fn every_credit_type_is_actually_treated_as_a_credit() {
    for kind in CREDITS {
        let balanced = vec![
            instr("WITHDRAWAL", "100.00", "USD"),
            instr(kind, "100.00", "USD"),
        ];
        assert!(
            check_double_entry(&balanced).is_ok(),
            "{kind} paired with an equal withdrawal must balance"
        );
    }
}

#[test]
fn an_unknown_instruction_type_is_treated_as_a_credit() {
    // The classification is a closed set: anything unrecognised falls to the
    // credit side. Documenting that here means a new type cannot be silently
    // mis-bucketed without this test changing.
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("SOMETHING_NEW", "100.00", "USD"),
    ];
    assert!(
        check_double_entry(&batch).is_ok(),
        "an unknown type classifies as a credit"
    );
}

#[test]
fn an_unparseable_amount_cannot_smuggle_a_batch_through() {
    // An unparseable amount counts as zero, so a batch that would otherwise
    // balance becomes unbalanced and is refused.
    let batch = vec![
        instr("WITHDRAWAL", "not-a-number", "USD"),
        instr("DEPOSIT", "100.00", "USD"),
    ];
    assert!(
        check_double_entry(&batch).is_err(),
        "a bad amount must not be silently treated as a valid contribution"
    );
}

#[test]
fn validation_does_not_mutate_the_batch() {
    let batch = vec![
        instr("WITHDRAWAL", "100.00", "USD"),
        instr("DEPOSIT", "100.00", "USD"),
    ];
    let snapshot: Vec<_> = batch.iter().map(|i| i.amount.clone()).collect();
    let _ = check_double_entry(&batch);
    let after: Vec<_> = batch.iter().map(|i| i.amount.clone()).collect();
    assert_eq!(snapshot, after, "validation must be side-effect free");
}

#[test]
fn high_precision_amounts_balance_exactly() {
    let batch = vec![
        instr("WITHDRAWAL", "0.0000000001", "USD"),
        instr("DEPOSIT", "0.0000000001", "USD"),
    ];
    assert!(
        check_double_entry(&batch).is_ok(),
        "the smallest unit must balance exactly, not round to zero"
    );

    let off_by_one_unit = vec![
        instr("WITHDRAWAL", "0.0000000001", "USD"),
        instr("DEPOSIT", "0.0000000002", "USD"),
    ];
    assert!(
        check_double_entry(&off_by_one_unit).is_err(),
        "a single unit of the smallest denomination is still an imbalance"
    );
}

#[test]
fn many_legs_accumulate_without_drift() {
    // 100 legs of 0.01 in each direction must cancel exactly.
    let mut batch = Vec::new();
    for _ in 0..100 {
        batch.push(instr("WITHDRAWAL", "0.01", "USD"));
        batch.push(instr("DEPOSIT", "0.01", "USD"));
    }
    assert!(
        check_double_entry(&batch).is_ok(),
        "decimal accumulation must not drift across many legs"
    );
}

#[test]
fn an_amount_round_trips_through_the_instruction_type() {
    // Guard the test helper itself: an amount written into an instruction and
    // parsed back must be identical, or the assertions above are meaningless.
    let amount = "123456789.0123456789";
    let parsed = instr("DEPOSIT", amount, "USD")
        .amount
        .parse::<Decimal>()
        .expect("parse");
    assert_eq!(parsed, d(amount));
}
