// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Auth token verification for Ledger.
//! Re-exports the shared types from the sentin8-auth-client SDK and provides
//! thin wrappers matching the original Ledger call sites (taking `&LedgerConfig` + `&HeaderMap`).
//!  : step 5 is the ONLY gate (policy design §4.3). The
//! `require_any_scope` helper is gone - every handler verifies the token
//! (steps 1-4) with [`verify_token`], then evaluates a
//! `bank8:ledger:<resource>:<action>` Shield action via `crate::policy::require`
//! (`EvalTarget::new(...)`). Platform sets mirror the same scope vocabulary
//! over the LIVE effective scope set, so authorization behavior for
//! scope-holding callers is unchanged while Shield (roles/relations/attrs)
//! becomes the decision.

use axum::http::{self, HeaderMap, StatusCode};

use crate::config::LedgerConfig;

pub use sentin8::auth::client::AuthContext;

/// Verify the Bearer token and return the auth context (steps 1-4: identity
/// + signature + expiry + tenant). NO scope check - step 5
///
/// (`crate::policy::require`) is the authorization decision.
pub async fn verify_token(
    config: &LedgerConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.sentin8_auth_client, headers).await
}

/// Bearer-first, certificate fallback (DESIGN §5) - the canonical order Sys
/// uses.
///
/// A Bearer JWT always wins (user/delegated/acting-actor flows, where
/// `act.sub` names the acting user). The client-certificate workload identity
/// is resolved ONLY when no Authorization header is present, which is the
/// pure-M2M shape: Payments/Lending/Accounting/Branch present a workload
/// certificate and no token at all.
///
/// Without this branch the money path was dead end-to-end: the callers are
/// built with `build_workload_http` (the TLS handshake IS the identity, no
/// token is minted anywhere), so a bearer-only check answered
/// `401 missing Authorization header` on every call.
///
/// Every route a service caller reaches uses this, not [`verify_token`]
/// alone: the switch and the credit engine read availability, rates and
/// funding places with the same certificate they post with, so a read that
/// demanded a bearer would fail the path the money path depends on.
pub async fn verify(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &LedgerConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    let has_bearer =
        headers.contains_key(http::header::AUTHORIZATION) || headers.contains_key("authorization");
    if !has_bearer {
        if let Some(workload) =
            sentin8::auth::client::resolve_workload_identity(registry, headers).await?
        {
            let tls = sentin8::middleware::context::TLSContext::from_headers(headers);
            return Ok(AuthContext::from_workload(workload, tls.env_id));
        }
    }
    verify_token(config, headers).await
}

/// Whether the caller is a SERVICE (machine) caller: an M2M token or a
/// workload certificate. Both project `token_tp = "m2m"`.
///
/// The rule the credit engine already applies (`caller_customer` in
/// bank8-lending): a service acts for the bank - the authorization switch,
/// the collateral feeds, the nightly sweep - and is not bound to one customer.
pub fn is_service_caller(auth: &AuthContext) -> bool {
    auth.claims.token_tp == "m2m"
}

/// Whether the caller is a CUSTOMER holder: bound to one customer's records.
///
/// NOT `!holder:view-all` alone: every workload certificate lacks that scope
/// (it is M2M-only), so a scope-only rule classified the authorization switch
/// as a customer holder - and a holder with no acting user id is answered
/// not-found, which made every service read fail closed on its own account
/// lookup. A service caller is never a holder.
pub fn is_customer_holder(auth: &AuthContext) -> bool {
    !is_service_caller(auth) && auth.claims.is_holder()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentin8::auth::client::VerifiedClaims;

    fn claims(token_tp: &str, scope: &str) -> VerifiedClaims {
        VerifiedClaims {
            sub: "subject".into(),
            iss: "https://auth.test.invalid".into(),
            aud: "bank8-ledger".into(),
            jti: "jti".into(),
            iat: 0,
            exp: i64::MAX,
            token_tp: token_tp.into(),
            scope: scope.into(),
            env_id: Some(uuid::Uuid::nil().to_string()),
            email: None,
            act: None,
            vertical: None,
            service_type: None,
        }
    }

    fn ctx(token_tp: &str, scope: &str) -> AuthContext {
        AuthContext {
            claims: claims(token_tp, scope),
            workload: None,
        }
    }

    #[test]
    fn a_service_caller_is_not_a_customer_holder() {
        // The switch's workload certificate: an m2m token with bank scopes and
        // no holder:view-all (that scope is M2M-only and no grant carries it).
        let service = ctx("m2m", "bank8:ledger:holds:read bank8:ledger:postings:write");
        assert!(is_service_caller(&service));
        assert!(
            !is_customer_holder(&service),
            "a service caller must not be treated as a customer holder"
        );
    }

    #[test]
    fn a_customer_session_is_a_holder() {
        let customer = ctx("access", "openid bank8:ledger:accounts:read");
        assert!(!is_service_caller(&customer));
        assert!(is_customer_holder(&customer));
    }

    #[test]
    fn a_holder_view_all_token_is_not_a_holder() {
        let staff = ctx("access", "sentin8:holder:view-all");
        assert!(!is_customer_holder(&staff));
    }

    #[test]
    fn the_wire_certificate_route_is_the_only_credential_rule() {
        // The routes a service caller reaches authenticate with bearer-first,
        // certificate-fallback: the source of each handler must name `verify`,
        // not `verify_token` alone.
        let holds = include_str!("handlers/holds.rs");
        assert!(
            holds.contains("auth::verify(&state.workload_registry, &state.config, &headers)"),
            "the holds routes must accept the workload certificate"
        );
        assert!(
            !holds.contains("auth::verify_token(&state.config, &headers)"),
            "no holds route may demand a bearer alone: a service caller has none"
        );
        let funding = include_str!("handlers/funding_places.rs");
        assert!(
            funding.contains("auth::verify(&state.workload_registry, &state.config, &headers)"),
            "the funding-places read must accept the workload certificate"
        );
        assert!(
            !funding.contains("auth::verify_token(&state.config, &headers)"),
            "the funding-places read must not demand a bearer alone"
        );
        let accounts = include_str!("handlers/accounts.rs");
        assert!(
            accounts.contains("auth::verify(&state.workload_registry, &state.config, &headers)"),
            "the account reads must accept the workload certificate"
        );
        assert!(
            !accounts.contains("auth::verify_token(&state.config, &headers)"),
            "no account route may demand a bearer alone"
        );
    }

    #[test]
    fn a_service_caller_reaches_a_customer_account_through_the_holder_check() {
        // The holder check answers Ok for a service caller and refuses a
        // holder naming another customer's account. The source must use the
        // service's one rule, not `is_holder` alone.
        let holds = include_str!("handlers/holds.rs");
        assert!(
            holds.contains("crate::auth::is_customer_holder(auth)"),
            "the holds holder check must use the service-aware rule"
        );
    }
}
