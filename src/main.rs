// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Ledger - core ledger, posting engine, product library.
//! See `services/ledger/DESIGN.md`.
//! Boot runs on the platform `sentin8-shell` crate (design
//! `sentin8/design/sentin8-sentin8-shell-technical-design.md`): registration
//! flag, PQ provider, config, capped pool, PG18 check, state binding, OpenAPI
//! merge, middleware stack and PQ-TLS listener are owned by the shell. This
//! binary supplies only its registration data, state and routes.

// allocation in the process routes through it). Rationale in the workspace
// Cargo.toml: glibc's per-thread arenas fragment under the many-worker tokio
// runtime and never return memory; measured 4 MB+ RSS growth per request
#[allow(dead_code)]
mod auth;
// The product-data modules below are libraries: `lib.rs` exposes them whole and
// the 225 unit tests exercise them directly, but this binary reaches only the
// slice its scheduled work needs (a deposit's maturity dates, a hold's release
// rule, an interest term's posting cadence). Without this annotation the
// remainder is reported `never used` and - because CI denies warnings - the
// blocking build gate fails. Every sibling module here already carries the same
// annotation for the same reason.
#[allow(dead_code)]
mod collections;
#[allow(dead_code)]
mod config;
#[allow(dead_code)]
mod cron_client;
#[allow(dead_code)]
mod deferred_fees;
#[allow(dead_code)]
mod deposits;
#[allow(dead_code)]
mod equity;
#[allow(dead_code)]
mod func_hooks;
#[allow(dead_code)]
mod funding_places;
#[allow(dead_code)]
mod handlers;
#[allow(dead_code)]
mod holds;
#[allow(dead_code)]
mod interest;
mod ledger_aliases;
#[allow(dead_code)]
mod modules;
#[allow(dead_code)]
mod openapi;

// The utoipa dump as a fn pointer for registration.rs (which cannot
// name crate::openapi - embedded test harnesses have no openapi module;
// see registration.rs and the mirrored static in lib.rs).
#[cfg_attr(test, allow(dead_code))]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::LedgerOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};

mod policy;
mod registration;
#[allow(dead_code)]
mod server;
#[allow(dead_code)]
mod statements;
#[allow(dead_code)]
mod tax;
#[allow(dead_code)]
mod tenant_snapshot;
#[allow(dead_code)]
mod types;

use utoipa::OpenApi;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    sentin8::shell::serve(
        sentin8::shell::Sentin8Shell::new("bank8:ledger", "BANK8_LEDGER")
            .with_registration(registration::print)
            .with_state(server::build_state)
            .with_own_health()
            .with_router(|router, _state| server::routes(router))
            .with_openapi(openapi::LedgerOpenApi::openapi()),
    )
    .await
}
