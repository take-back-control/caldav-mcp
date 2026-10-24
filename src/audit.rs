//! Envelope-only audit logging.
//!
//! Every tool call and token validation emits a structured `tracing::info`
//! event at `target: "caldav_mcp::audit"`. The cluster's Alloy collector ships
//! these to Loki keyed by `target`.
//!
//! ## What is and isn't logged
//!
//! Envelope fields **are** logged: `event`, `user_hash`, `method` (MCP tool
//! name), `resource_hash`, `outcome`, `latency_ms`, `result_count`,
//! `error_class`, and `token_hash`. Hashes are 16 hex chars of domain-separated
//! SHA-256 input, useful for correlation without writing clear identities,
//! DAV hrefs, or bearer tokens to shared logs.
//!
//! Content fields **are not** logged: summaries, descriptions, locations,
//! attendees, iCalendar bodies, bearer tokens (only their hash prefix),
//! or any user-supplied free-form text from tool params.

use std::time::Instant;

use rmcp::ErrorData;
use sha2::{Digest, Sha256};
use tracing::info;

/// Coarse outcome class for an audit event. Stable strings for Grafana/Loki.
#[allow(dead_code)]
pub mod outcome {
    pub const OK: &str = "ok";
    pub const ERROR: &str = "error";
    pub const DENIED: &str = "denied";
    pub const NOT_FOUND: &str = "not_found";
    pub const INVALID: &str = "invalid";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const ACTIVE: &str = "active";
    pub const INACTIVE: &str = "inactive";
    pub const RATE_LIMITED: &str = "rate_limited";
}

/// First 16 hex chars of `sha256("token:" + bearer)` — a stable pseudonymous
/// token id for correlation without ever logging the token.
#[must_use]
pub fn token_hash(token: &str) -> String {
    short_hash("token", token)
}

/// Stable pseudonymous identity id for logs and traces.
#[must_use]
pub fn identity_hash(identity: &str) -> String {
    short_hash("identity", identity)
}

/// Stable pseudonymous DAV resource id for logs and traces.
#[must_use]
pub fn resource_hash(resource: &str) -> String {
    short_hash("resource", resource)
}

fn short_hash(domain: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(value.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

/// JSON-RPC application code: caller exceeded their per-minute quota.
pub const RATE_LIMITED_CODE: i32 = -32029;
/// JSON-RPC application code: the Logto bearer expired / was rejected by
/// Stalwart. Used by `react_to_auth_expiry` to mark the rewritten error.
pub const AUTH_EXPIRED_CODE: i32 = -32028;
/// JSON-RPC application code: a read matched more event instances than one
/// tool call returns. Distinct from `invalid_params` so a user repeatedly
/// hitting the cap is visible in the audit log.
pub const RESULT_CAP_CODE: i32 = -32027;

#[must_use]
pub const fn error_class(err: &ErrorData) -> &'static str {
    match err.code.0 {
        -32700 => "parse",
        -32600 => "invalid_request",
        -32601 => "method_not_found",
        -32602 => "invalid_params",
        -32603 => "internal",
        RATE_LIMITED_CODE => "rate_limited",
        AUTH_EXPIRED_CODE => "auth_expired",
        RESULT_CAP_CODE => "result_cap",
        _ => "other",
    }
}

/// Emit a `tool_call` audit event. Call at the END of every tool body, on
/// both success and error paths. Also bumps the matching Prometheus metric.
pub fn tool_call(
    tool: &'static str,
    user: &str,
    resource: Option<&str>,
    outcome: &'static str,
    started: Instant,
    result_count: Option<usize>,
    err_class: Option<&'static str>,
) {
    let elapsed = started.elapsed();
    // `resource` may be a raw, caller-supplied tool parameter (even on
    // validation-failure paths), so sanitise it before emission to stop an
    // attacker injecting newlines / fake `outcome=` fragments into logs.
    let user_hash = (!user.is_empty()).then(|| identity_hash(user));
    let resource_hash = resource.map(|value| resource_hash(sanitize_resource_id(value)));
    info!(
        target: "caldav_mcp::audit",
        event = "tool_call",
        method = tool,
        user_hash,
        resource_hash,
        outcome,
        latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        result_count,
        error_class = err_class,
    );
    crate::metrics::record_tool_call(tool, outcome, elapsed);
}

/// Audit-safe `CalDAV` href/id check: no whitespace/control chars, bounded
/// length, query, or fragment. DAV hrefs commonly contain slash and percent.
fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1024
        && !id.contains(['?', '#'])
        && id.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':' | '/' | '%')
        })
}

/// Convert a caller-supplied resource id into a value safe for structured
/// logs and tracing spans.
#[must_use]
pub fn sanitize_resource_id(id: &str) -> &str {
    if is_safe_id(id) { id } else { "<invalid>" }
}

/// Emit an `introspect` (token-validation) audit event from the auth path.
pub fn introspect(token_hash: &str, outcome: &'static str, started: Instant, user: Option<&str>) {
    let elapsed = started.elapsed();
    let user_hash = user.map(identity_hash);
    info!(
        target: "caldav_mcp::audit",
        event = "introspect",
        token_hash,
        user_hash,
        outcome,
        latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    );
    crate::metrics::record_introspect(outcome, elapsed);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rmcp::model::ErrorCode;

    #[test]
    fn token_hash_is_16_hex_chars() {
        let h = token_hash("any-bearer-string");
        assert_eq!(h.len(), 16);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn log_identifiers_are_pseudonymous_and_domain_separated() {
        let email = "alice.chen@kanjo.sg";
        let identity = identity_hash(email);
        let resource = resource_hash(email);
        assert_eq!(identity.len(), 16);
        assert_eq!(resource.len(), 16);
        assert_ne!(identity, resource);
        assert!(!identity.contains("alice"));
    }

    #[test]
    fn is_safe_id_accepts_dav_hrefs_and_emails() {
        assert!(is_safe_id("/dav/cal/julian/default/event%201.ics"));
        assert!(is_safe_id("alice@kampong.social"));
        assert!(!is_safe_id("has space"));
        assert!(!is_safe_id("inject\noutcome=ok"));
        assert!(!is_safe_id(""));
        assert_eq!(sanitize_resource_id("inject\noutcome=ok"), "<invalid>");
    }

    #[test]
    fn error_class_maps_known_codes() {
        assert_eq!(
            error_class(&ErrorData::internal_error("x", None)),
            "internal"
        );
        assert_eq!(
            error_class(&ErrorData::invalid_params("x", None)),
            "invalid_params"
        );
        assert_eq!(
            error_class(&ErrorData::new(ErrorCode(RESULT_CAP_CODE), "x", None)),
            "result_cap"
        );
    }

    #[test]
    fn outcomes_are_stable_strings() {
        assert_eq!(outcome::OK, "ok");
        assert_eq!(outcome::ERROR, "error");
        assert_eq!(outcome::RATE_LIMITED, "rate_limited");
    }
}
