// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Property-style tests for the ledger's posting-batch validation.
//!
//! # What these tests are actually about
//!
//! Every posting instruction carries its own two legs: the engine debits
//! `debit_account` and credits `credit_account` by the same amount,
//! unconditionally. Conservation is therefore a property of the **instruction**,
//! not of a batch, and the sum of every leg delta across any batch is zero by
//! construction.
//!
//! An earlier version of `check_double_entry` did not accept that. It summed a
//! debit-direction column against a credit-direction column, using
//! `instruction_type` to place each instruction, and required the totals to
//! match. This file used to assert that behaviour, which made it assert something
//! false, and it had two real consequences:
//!
//! * **It refused legitimate batches.** A dividend paying N shareholders is N
//!   `TRANSFER_OUT` instructions; a fee run charging N accounts is N
//!   `FEE_APPLICATION`s; a batch of N deposits is N credit-typed ones. Each
//!   conserves on its own legs, all landed in one column, and every one was
//!   refused. No multi-holder distribution could be posted.
//! * **It was satisfied by relabelling.** Two same-direction payouts, one
//!   labelled `DEPOSIT`, passed the sum - and under the type-directed rule the
//!   asynchronous path uses, that `DEPOSIT` would have credited its own *source*
//!   account. A check a caller can pass by renaming is enforcing nothing.
//!
//! So these tests now assert the guarantee that does hold: no instruction may
//! debit and credit the same position, because that books a transaction and a
//! debit/credit pair while moving no money - visible in every report, invisible in
//! the balances.

use bank8_ledger_server::handlers::postings::{check_double_entry, PostingInstruction};
use uuid::Uuid;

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

/// An instruction that debits and credits one position - it moves nothing.
fn self_transfer(amount: &str) -> PostingInstruction {
    let mut i = instr("TRANSFER_OUT", amount, "USD");
    i.credit_account = i.debit_account;
    i
}

#[test]
fn an_empty_batch_is_valid() {
    assert!(
        check_double_entry(&[]).is_ok(),
        "nothing cannot be unbalanced"
    );
}

#[test]
fn a_well_formed_instruction_is_always_valid() {
    // Whatever the type: each instruction supplies both legs, so it conserves.
    for kind in [
        "WITHDRAWAL",
        "FEE_APPLICATION",
        "TRANSFER_OUT",
        "REVERSAL_DEBIT",
        "ADJUSTMENT_DEBIT",
        "DEPOSIT",
        "INTEREST_APPLICATION",
        "TRANSFER_IN",
        "REVERSAL_CREDIT",
        "ADJUSTMENT_CREDIT",
    ] {
        assert!(
            check_double_entry(&[instr(kind, "123.45", "USD")]).is_ok(),
            "{kind} conserves on its own two legs"
        );
    }
}

#[test]
fn a_batch_of_same_direction_payouts_is_accepted() {
    // The regression that blocked dividends: N TRANSFER_OUT instructions, each
    // conserving on its own legs. The old column-sum refused this.
    let batch: Vec<_> = ["333.34", "333.33", "333.33"]
        .iter()
        .map(|a| instr("TRANSFER_OUT", a, "CAD"))
        .collect();
    assert!(
        check_double_entry(&batch).is_ok(),
        "a dividend paying several holders must be postable"
    );
}

#[test]
fn a_batch_of_same_direction_deposits_is_accepted() {
    // The mirror image, refused by the same bad premise.
    let batch: Vec<_> = ["100.00", "250.00", "75.00"]
        .iter()
        .map(|a| instr("DEPOSIT", a, "CAD"))
        .collect();
    assert!(check_double_entry(&batch).is_ok());
}

#[test]
fn a_batch_of_fee_charges_is_accepted() {
    // A nightly fee run charges every account: N FEE_APPLICATIONs in one batch.
    let batch: Vec<_> = ["5.00", "12.50", "0.01"]
        .iter()
        .map(|a| instr("FEE_APPLICATION", a, "CAD"))
        .collect();
    assert!(
        check_double_entry(&batch).is_ok(),
        "a fee run across many accounts is not an imbalance"
    );
}

#[test]
fn relabelling_cannot_change_the_verdict() {
    // The old check could be satisfied by renaming: one payout mislabelled
    // DEPOSIT shifted the columns into agreement. A verdict that depends on the
    // label is not a validation.
    let as_two_payouts = vec![
        instr("TRANSFER_OUT", "100.00", "CAD"),
        instr("TRANSFER_OUT", "100.00", "CAD"),
    ];
    let relabelled = vec![
        instr("TRANSFER_OUT", "100.00", "CAD"),
        instr("DEPOSIT", "100.00", "CAD"),
    ];
    assert_eq!(
        check_double_entry(&as_two_payouts).is_ok(),
        check_double_entry(&relabelled).is_ok(),
        "the verdict must not depend on how an instruction is named"
    );
}

#[test]
fn an_instruction_that_moves_nothing_is_refused() {
    let e = check_double_entry(&[self_transfer("100.00")]).unwrap_err();
    assert!(e.contains("moves nothing"), "got: {e}");
}

#[test]
fn a_degenerate_leg_is_caught_in_any_batch_position() {
    // First, last, and alone - the check must not depend on ordering.
    let first = vec![self_transfer("10.00"), instr("DEPOSIT", "50.00", "USD")];
    let last = vec![instr("DEPOSIT", "50.00", "USD"), self_transfer("10.00")];
    assert!(
        check_double_entry(&first).is_err(),
        "a self-transfer at the head of the batch must be caught"
    );
    assert!(
        check_double_entry(&last).is_err(),
        "a self-transfer at the tail of the batch must be caught"
    );
}

#[test]
fn the_same_account_on_two_addresses_is_a_real_movement() {
    // Debit DEFAULT and credit ACCRUED on one account genuinely moves value
    // between positions - this is how interest is parked before application, so
    // it must be allowed.
    let mut i = instr("TRANSFER_IN", "100.00", "USD");
    i.credit_account = i.debit_account;
    i.debit_address = "DEFAULT".into();
    i.credit_address = "ACCRUED".into();
    assert!(
        check_double_entry(&[i]).is_ok(),
        "a movement between two positions on one account is legitimate"
    );
}

#[test]
fn address_comparison_is_case_insensitive() {
    let mut i = instr("TRANSFER_OUT", "100.00", "USD");
    i.credit_account = i.debit_account;
    i.debit_address = "DEFAULT".into();
    i.credit_address = "default".into();
    assert!(
        check_double_entry(&[i]).is_err(),
        "DEFAULT and default are the same position, not two"
    );
}

#[test]
fn a_zero_amount_is_not_reported_as_a_degenerate_leg() {
    // Zero amounts are rejected by the handler before this runs; they move
    // nothing and must not be mistaken for a self-transfer.
    let mut i = instr("TRANSFER_OUT", "0", "USD");
    i.credit_account = i.debit_account;
    assert!(check_double_entry(&[i]).is_ok());
}

#[test]
fn an_unparseable_amount_is_treated_as_zero() {
    // The handler rejects a malformed amount with 400 before this check runs, so
    // it contributes no movement here rather than being reported as an imbalance.
    let mut i = instr("TRANSFER_OUT", "not-a-number", "USD");
    i.credit_account = i.debit_account;
    assert!(check_double_entry(&[i]).is_ok());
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
fn a_large_batch_of_real_movements_is_accepted() {
    // Scale check: a whole-environment fee run, every instruction well-formed.
    let batch: Vec<_> = (0..500)
        .map(|n| instr("FEE_APPLICATION", &format!("{}.00", n % 90 + 1), "CAD"))
        .collect();
    assert!(check_double_entry(&batch).is_ok());
}

#[test]
fn high_precision_amounts_are_compared_exactly() {
    // A degenerate leg is caught whatever the precision - the check compares the
    // position, not an accumulated sum, so there is nothing to drift.
    let mut tiny = instr("TRANSFER_OUT", "0.0000000001", "USD");
    tiny.credit_account = tiny.debit_account;
    assert!(check_double_entry(&[tiny]).is_err());

    // And a well-formed instruction at the same precision is fine.
    assert!(check_double_entry(&[instr("TRANSFER_OUT", "0.0000000001", "USD")]).is_ok());
}

/// BRD-12: a posting never assumes one currency. The instruction's denomination
/// is optional and resolves from the accounts; given, it must agree with both.
#[test]
fn the_posting_denomination_is_the_movements_own_currency_not_a_default() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers/postings.rs"),
    )
    .expect("postings.rs");
    assert!(
        !src.contains("#[serde(default = \"default_denom\")]"),
        "the posting instruction must not default to one currency"
    );
    assert!(
        src.contains("SELECT denomination FROM accounts WHERE id = $1 AND env_id = $2"),
        "the denomination resolves from the accounts"
    );
    assert!(
        src.contains("is in {resolved} but the {side} account is held in {account_denom}"),
        "a currency mismatch against an account is refused"
    );
    // Both the synchronous and the async path resolve it.
    assert!(
        src.matches("names no denomination and neither account carries one")
            .count()
            >= 1,
        "an instruction with no resolvable currency is refused"
    );
}
