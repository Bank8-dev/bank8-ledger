// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! The cron proxy-back credential (TST-8, DESIGN.md "The funding places" and
//! the internal schedule route).
//!
//! Sentin8:Cron fires the ledger's internal schedule route, the func-host
//! proxy-back and the statement-regeneration step with its workload
//! certificate and NO bearer token. A bearer-only check answered 401 on every
//! fire, so a scheduled posting or statement never ran on a live fleet.

use std::path::Path;

fn src(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(name))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The handler body from a `pub async fn NAME(` marker to the next item.
fn body(text: &str, marker: &str) -> String {
    let start = text
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} not found"));
    let rest = &text[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    rest[..end].to_string()
}

#[test]
fn the_three_cron_internal_routes_accept_the_workload_certificate() {
    for (file, marker) in [
        (
            "src/handlers/schedules.rs",
            "pub async fn internal_schedule_run(",
        ),
        ("src/handlers/func_host.rs", "pub async fn func_host("),
        (
            "src/handlers/statement_regen.rs",
            "pub async fn statement_regen_step(",
        ),
    ] {
        let text = src(file);
        let b = body(&text, marker);
        assert!(
            b.contains("auth::verify(&state.workload_registry, &state.config, &headers)"),
            "{file} {marker} must authenticate with the certificate fallback"
        );
        assert!(
            !b.contains("auth::verify_token(&state.config, &headers)"),
            "{file} {marker} must not demand a bearer alone: cron has none"
        );
    }
}

#[test]
fn the_cron_workload_is_granted_the_schedule_scope() {
    let text = src("src/registration.rs");
    assert!(
        text.contains("workload: \"sentin8:cron\""),
        "the cron workload is declared in the M2M grants"
    );
    assert!(
        text.contains("\"bank8:ledger:schedules:write\""),
        "the cron workload carries the scope the internal schedule route checks"
    );
}

#[test]
fn the_cron_grant_resolves_through_the_workload_registry() {
    // The workload map entries are published from the registration's grants;
    // a grant with no scopes is skipped at publish, so the list must be
    // non-empty for the cron row to land.
    let text = src("src/registration.rs");
    let start = text
        .find("workload: \"sentin8:cron\"")
        .expect("the cron grant");
    let rest = &text[start..];
    let end = rest.find("},").expect("the grant end");
    let grant = &rest[..end];
    assert!(
        grant.contains("scopes: &[\"bank8:ledger:schedules:write\"]"),
        "the cron grant carries a scope, so the map entry is published"
    );
}

#[test]
fn every_ledger_handler_route_accepts_the_workload_certificate() {
    // TST-8: every route a service caller reaches uses the dual `verify`,
    // never a bearer-only check. The switch and the credit engine present a
    // workload certificate and no bearer token.
    let mut offenders = Vec::new();
    for entry in
        std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers")).unwrap()
    {
        let path = entry.unwrap().path();
        if path.extension().map(|e| e != "rs").unwrap_or(true) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        for (i, line) in text.lines().enumerate() {
            if line.contains("verify_token(") && !line.contains("fn verify_token") {
                offenders.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "bearer-only call sites remain: {}",
        offenders.join("; ")
    );
}
