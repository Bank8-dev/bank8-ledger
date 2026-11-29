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
/// pure-M2M shape: Payments/Lending/Accounting/Branch posting to
/// `/v1/postings` present a workload certificate and no token at all.
///
/// Without this branch the money path was dead end-to-end: the callers are
/// built with `build_workload_http` (the TLS handshake IS the identity, no
/// token is minted anywhere), so a bearer-only check answered
/// `401 missing Authorization header` on every posting.
pub async fn verify(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &LedgerConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    let has_bearer = headers.contains_key(http::header::AUTHORIZATION)
        || headers.contains_key("authorization");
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
