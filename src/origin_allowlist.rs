//! Browser `Origin` allowlist for the MCP endpoint.
//!
//! The MCP Streamable HTTP transport requires servers to validate `Origin`
//! (DNS-rebinding defence). rmcp enforces it once
//! `StreamableHttpServerConfig::allowed_origins` is non-empty: a request
//! carrying a disallowed `Origin` gets `403`, and a request carrying none
//! (every non-browser MCP client) still passes.
//!
//! `CALDAV_MCP_ALLOWED_ORIGINS` overrides the list (comma-separated). Each entry
//! must name a scheme (`https://app.example`, `http://localhost:6274`) or be
//! the literal `null`. An entry without a port matches any port. When unset,
//! the list is the origin of the configured public URL plus the loopback
//! origins `http://localhost`, `http://127.0.0.1` and `http://[::1]` (any
//! port).

use anyhow::{Result, bail};
use axum::http::Uri;

/// Comma-separated `Origin` allowlist for `/mcp`.
pub const ENV_ALLOWED_ORIGINS: &str = "CALDAV_MCP_ALLOWED_ORIGINS";

/// Loopback origins allowed by default, on any port.
const LOOPBACK_ORIGINS: [&str; 3] = ["http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"];

/// rmcp warns about entries without a port and will stop matching any port.
fn any_port_unless_named(origin: &str) -> String {
    if origin.parse::<Uri>().is_ok_and(|uri| uri.port().is_some()) {
        origin.to_owned()
    } else {
        format!("{origin}:*")
    }
}

/// The default allowlist: the public URL's origin plus loopback.
pub fn default_allowed_origins(public_url: &str) -> Vec<String> {
    let mut origins = Vec::with_capacity(LOOPBACK_ORIGINS.len() + 1);
    if let Ok(url) = url::Url::parse(public_url) {
        let origin = url.origin();
        if origin.is_tuple() {
            origins.push(any_port_unless_named(&origin.ascii_serialization()));
        }
    }
    origins.extend(LOOPBACK_ORIGINS.iter().map(|s| (*s).to_owned()));
    origins
}

/// Parse `CALDAV_MCP_ALLOWED_ORIGINS`. Empty entries are skipped; an empty list is an
/// error, because rmcp reads an empty list as "validation off".
pub fn parse_allowed_origins(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        if entry.eq_ignore_ascii_case("null") {
            out.push("null".to_owned());
            continue;
        }
        let Ok(url) = url::Url::parse(entry) else {
            bail!("{ENV_ALLOWED_ORIGINS}: `{entry}` is not an origin (scheme required)");
        };
        let is_bare_origin = matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none();
        if !is_bare_origin {
            bail!(
                "{ENV_ALLOWED_ORIGINS}: `{entry}` must be scheme://host[:port] with an http(s) \
                 scheme and no path, query or credentials"
            );
        }
        out.push(any_port_unless_named(entry.trim_end_matches('/')));
    }
    if out.is_empty() {
        bail!("{ENV_ALLOWED_ORIGINS} is set but names no origin");
    }
    Ok(out)
}

/// The allowlist from the environment, or the default for `public_url`.
pub fn allowed_origins_from_env(public_url: &str) -> Result<Vec<String>> {
    match std::env::var(ENV_ALLOWED_ORIGINS) {
        Ok(raw) if !raw.trim().is_empty() => parse_allowed_origins(&raw),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(default_allowed_origins(public_url)),
        Err(e) => bail!("invalid {ENV_ALLOWED_ORIGINS}: {e}"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn default_is_public_origin_plus_loopback() {
        assert_eq!(
            default_allowed_origins("https://mcp.example.test/mcp"),
            vec![
                "https://mcp.example.test:*",
                "http://localhost:*",
                "http://127.0.0.1:*",
                "http://[::1]:*",
            ]
        );
    }

    #[test]
    fn parses_scheme_qualified_origins_and_null() {
        assert_eq!(
            parse_allowed_origins(
                " https://a.example , https://b.example:443 , http://localhost:6274/ ,null,"
            )
            .unwrap(),
            vec![
                "https://a.example:*",
                "https://b.example:443",
                "http://localhost:6274",
                "null"
            ]
        );
    }

    #[test]
    fn rejects_entries_that_are_not_bare_origins() {
        for bad in [
            "a.example",
            "localhost:8080",
            "ftp://a.example",
            "https://a.example/path",
            "https://a.example?q=1",
            "https://user@a.example",
            "",
            " , ",
        ] {
            assert!(
                parse_allowed_origins(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }
}
