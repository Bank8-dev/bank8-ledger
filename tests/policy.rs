// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Policy wiring for Bank8:Ledger.
//!
//! The policy contract itself lives in `bank8-policy-harness` so it is written
//! and fixed once rather than eight times. What stays here is the part that is
//! genuinely service-specific: **the list of actions this service's handlers
//! declare**. That list is the claim the coverage check verifies, so sharing it
//! would defeat its purpose.
//!
//! If a handler starts requiring a new action, add it below - the harness fails
//! until the declared scope-mirror permits it.

use bank8_ledger_server::registration::SCOPE_MIRROR_POLICIES;

const SERVICE: &str = "bank8:ledger";

/// Every action a handler in this service requires. Keep in sync with the
/// `EvalTarget::new(...)` calls in `src/handlers.rs`.
const HANDLER_ACTIONS: &[&str] = &[
    "bank8:ledger:accounts:read",
    "bank8:ledger:accounts:write",
    "bank8:ledger:audit:read",
    "bank8:ledger:balances:read",
    "bank8:ledger:customers:write",
    "bank8:ledger:dlq:read",
    "bank8:ledger:dlq:republish",
    "bank8:ledger:holds:read",
    "bank8:ledger:holds:write",
    "bank8:ledger:facility:write",
    "bank8:ledger:jobs:admin",
    "bank8:ledger:jobs:read",
    "bank8:ledger:postings:read",
    "bank8:ledger:postings:write",
    "bank8:ledger:products:publish",
    "bank8:ledger:products:read",
    "bank8:ledger:products:write",
    "bank8:ledger:schedules:read",
    "bank8:ledger:schedules:write",
];

#[test]
fn the_service_satisfies_the_platform_policy_contract() {
    bank8_policy_harness::assert_policy_contract(SERVICE, SCOPE_MIRROR_POLICIES, HANDLER_ACTIONS);
}
