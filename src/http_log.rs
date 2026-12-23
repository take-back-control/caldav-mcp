//! Request logging that never carries secrets.
//!
//! The default `TraceLayer` span records the full URI, which on
//! `/oauth/callback` and `/authorize` includes the authorization code and
//! state in the query string. [`request_span`] records method and path only.
//! [`rejection`] is the single WARN line for every 401/429 this server
//! produces itself: fixed fields only, never header values, tokens, query
//! strings, emails or session ids.

use axum::http::{Method, Request, StatusCode};
use tracing::Span;

/// Span for one HTTP request: method and path, never query or headers.
pub fn request_span<B>(request: &Request<B>) -> Span {
    tracing::debug_span!(
        "request",
        method = method_class(request.method()),
        path = %request.uri().path(),
    )
}

/// A standard method name, or `other` for an extension method (whose name
/// is caller-chosen text).
#[must_use]
pub const fn method_class(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PATCH => "PATCH",
        _ => "other",
    }
}

/// Fixed classification of a request path, safe for any log.
#[must_use]
pub fn path_class(path: &str) -> &'static str {
    match path {
        "/mcp" => "mcp",
        p if p.starts_with("/mcp/") => "mcp",
        "/token/introspect" => "introspect",
        "/token" => "token",
        "/authorize" => "authorize",
        "/oauth/callback" => "oauth_callback",
        "/register" => "register",
        "/health" => "health",
        p if p.starts_with("/.well-known/") => "well_known",
        _ => "other",
    }
}

/// One WARN line for an auth (401) or rate-limit (429) rejection.
///
/// `reason` is a fixed code chosen by the caller, never request data.
pub fn rejection(status: StatusCode, method: &Method, path: &str, reason: &'static str) {
    tracing::warn!(
        status = status.as_u16(),
        method = method_class(method),
        path_class = path_class(path),
        reason,
        "request rejected"
    );
}
