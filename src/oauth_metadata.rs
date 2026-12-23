//! OAuth 2.0 metadata + a Dynamic Client Registration shim.
//!
//! claude.ai onboards a remote MCP server purely through OAuth discovery +
//! **Dynamic Client Registration** (RFC 7591). Our `IdP` (Logto) exposes no DCR
//! endpoint, so a bare `authorization_servers: [Logto]` would dead-end the
//! connector at "couldn't register client".
//!
//! Fix: front Logto. We advertise *ourselves* as the authorization server in
//! the protected-resource metadata (RFC 9728), then serve RFC 8414
//! authorization-server metadata whose `authorize`/`token`/`jwks` endpoints
//! delegate straight to Logto but whose `registration_endpoint` points back at
//! our `/register` shim. The shim hands every caller one pre-provisioned Logto
//! public-SPA client (`CALDAV_MCP_DCR_CLIENT_ID`, redirect URIs already
//! whitelisted in Logto). The access token claude.ai ultimately presents is
//! still a Logto JWT for our resource indicator — validated unchanged by
//! `logto_oidc`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;
use serde_json::{Value, json};

use crate::config::Config;
use crate::oauth_redirect::is_allowed_redirect_uri;

/// Scopes claude.ai should request. `offline_access` lets Logto mint a refresh
/// token so the connector survives access-token expiry without a re-login.
fn scopes_supported() -> Vec<String> {
    vec![
        "openid".to_owned(),
        "profile".to_owned(),
        "email".to_owned(),
        "offline_access".to_owned(),
    ]
}

// ---------------------------------------------------------------------------
// Protected Resource Metadata (RFC 9728)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub bearer_methods_supported: Vec<&'static str>,
    pub scopes_supported: Vec<String>,
}

/// Canonical MCP resource identifier: `{origin}/mcp`.
///
/// RFC 9728 §3.3 and the MCP authorization spec require `resource` to match
/// the URL the client actually connects to. claude.ai tolerates the bare
/// origin; stricter clients (Grok Bot, `LangDock`) reject a token whose
/// advertised resource is the origin when they connected to `{origin}/mcp`.
///
/// `cfg.resource_url` stays the origin: it is the JWT audience Logto issues,
/// the RFC 8414 issuer, and the `/oauth/callback` base. Do not change
/// `CALDAV_MCP_RESOURCE_URL` to include `/mcp`.
pub fn mcp_resource(resource_url: &str) -> String {
    format!("{}/mcp", resource_url.trim_end_matches('/'))
}

impl ProtectedResourceMetadata {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            resource: mcp_resource(&cfg.resource_url),
            // Point at OURSELVES, not Logto: claude.ai then fetches our
            // /.well-known/oauth-authorization-server (which carries a
            // registration_endpoint). The authorize/token endpoints in that
            // document delegate to Logto.
            authorization_servers: vec![cfg.resource_url.clone()],
            bearer_methods_supported: vec!["header"],
            scopes_supported: scopes_supported(),
        }
    }
}

#[allow(clippy::unused_async)] // Axum requires async handlers.
pub async fn protected_resource_metadata(State(cfg): State<Config>) -> impl IntoResponse {
    Json(ProtectedResourceMetadata::from_config(&cfg))
}

// ---------------------------------------------------------------------------
// Authorization Server Metadata (RFC 8414)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    pub response_types_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub scopes_supported: Vec<String>,
    /// RFC 9207. `/oauth/callback` always echoes our `iss`, including on
    /// error. `ChatGPT` only uses its stable redirect URI
    /// (`https://chatgpt.com/connector_platform_oauth_redirect`) for servers
    /// that advertise this; otherwise it picks a per-connection
    /// `https://chatgpt.com/connector/oauth/{callback_id}` that no fixed
    /// allowlist can hold.
    pub authorization_response_iss_parameter_supported: bool,
}

impl AuthorizationServerMetadata {
    pub fn from_config(cfg: &Config) -> Self {
        // `authorization_server` is the Logto OIDC base, e.g.
        // `https://login.example.org/oidc`.
        let logto = &cfg.authorization_server;
        let us = &cfg.resource_url;
        Self {
            // The issuer is *us* — this document is fetched from our origin and
            // RFC 8414 requires issuer to equal that origin.
            issuer: us.clone(),
            // authorize/token MUST be same-origin as the issuer or claude.ai's
            // connector refuses to redirect (mix-up defense). We proxy both to
            // Logto (see oauth_proxy). jwks stays on Logto — it's just keys and
            // not subject to the same-origin rule.
            authorization_endpoint: format!("{us}/authorize"),
            token_endpoint: format!("{us}/token"),
            jwks_uri: format!("{logto}/jwks"),
            userinfo_endpoint: format!("{logto}/me"),
            registration_endpoint: cfg
                .dcr_client_id
                .as_ref()
                .map(|_| format!("{}/register", cfg.resource_url)),
            response_types_supported: vec!["code"],
            grant_types_supported: vec!["authorization_code", "refresh_token"],
            code_challenge_methods_supported: vec!["S256"],
            // Our DCR client is a public PKCE SPA — no client secret.
            token_endpoint_auth_methods_supported: vec!["none"],
            scopes_supported: scopes_supported(),
            authorization_response_iss_parameter_supported: true,
        }
    }
}

#[allow(clippy::unused_async)] // Axum requires async handlers.
pub async fn authorization_server_metadata(State(cfg): State<Config>) -> impl IntoResponse {
    Json(AuthorizationServerMetadata::from_config(&cfg))
}

// ---------------------------------------------------------------------------
// Dynamic Client Registration shim (RFC 7591)
// ---------------------------------------------------------------------------

/// Returns the single pre-provisioned Logto public client for allowed
/// registrations. Because the proxy hides the real client redirect URI from
/// Logto, we enforce the same exact redirect URI allowlist before echoing
/// requested redirect URIs for protocol conformance.
#[allow(clippy::unused_async)] // Axum requires async handlers.
pub async fn register(State(cfg): State<Config>, body: Option<Json<Value>>) -> impl IntoResponse {
    let Some(client_id) = cfg.dcr_client_id else {
        return (
            StatusCode::NOT_FOUND,
            "dynamic client registration is not configured\n",
        )
            .into_response();
    };

    let redirect_uris: Vec<String> = body
        .as_ref()
        .and_then(|Json(v)| v.get("redirect_uris"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let rejected: Vec<&String> = redirect_uris
        .iter()
        .filter(|uri| !is_allowed_redirect_uri(&cfg.oauth_redirect_uris, uri))
        .collect();
    if !rejected.is_empty() {
        // RFC 7591 §3.2.2: a JSON error object, not plain text. ChatGPT and
        // Langdock show only a generic "settings rejected" for a body they
        // cannot parse. The URI itself is caller-supplied text and is not
        // logged; its hash lets an operator confirm which allowlist entry is
        // missing: it is the first 16 hex chars of sha256("resource:" + uri).
        let rejected_hashes: Vec<String> = rejected
            .iter()
            .map(|uri| crate::audit::resource_hash(uri))
            .collect();
        tracing::warn!(
            endpoint = "register",
            reason = "redirect_uri_not_allowlisted",
            rejected_count = rejected.len(),
            ?rejected_hashes,
            "rejected redirect_uri"
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uri is not on this server's allowlist",
            })),
        )
            .into_response();
    }

    // RFC 7591 §2: a redirect-based client must name its redirect URIs, and
    // §3.2.2 refuses one that does not with `invalid_redirect_uri`. Without
    // this a body with no usable `redirect_uris` got 201 and a client that can
    // never complete the flow.
    if redirect_uris.is_empty() {
        tracing::warn!(
            endpoint = "register",
            status = 400,
            reason = "no_redirect_uri",
            "rejected registration without a usable redirect_uri"
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must list at least one redirect URI",
            })),
        )
            .into_response();
    }

    let resp = json!({
        "client_id": client_id,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "redirect_uris": redirect_uris,
        "scope": "openid profile email offline_access",
        "client_id_issued_at": now_unix(),
    });
    (StatusCode::CREATED, Json(resp)).into_response()
}

fn now_unix() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

/// Build the `WWW-Authenticate` value our 401 responses set. claude.ai parses
/// `resource_metadata` and walks back to discover the authorization server.
pub fn www_authenticate_header(resource_url: &str) -> String {
    challenge(resource_url, None)
}

/// Challenge for a request that *did* present a bearer we rejected.
///
/// RFC 6750 §3 / RFC 9728 §5.1: when a token was supplied and refused, the
/// challenge carries `error="invalid_token"`. Clients use that to tell
/// "this token is bad, re-run OAuth" apart from "no token supplied" — some
/// (Cursor, Grok Bot) will not refresh without it, and instead surface a
/// dead connector to the user.
pub fn www_authenticate_invalid_token(resource_url: &str) -> String {
    challenge(resource_url, Some("invalid_token"))
}

fn challenge(resource_url: &str, error: Option<&str>) -> String {
    let mut v = format!(
        r#"Bearer resource_metadata="{resource_url}/.well-known/oauth-protected-resource/mcp""#
    );
    if let Some(error) = error {
        use std::fmt::Write as _;
        // Appending keeps `resource_metadata` at a stable offset for the
        // naive substring parsers in the wild.
        let _ = write!(
            v,
            r#", error="{error}", error_description="The access token is expired, revoked, or was issued for a different resource.""#
        );
    }
    v
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn test_config() -> Config {
        Config::new(
            "https://caldav-mcp.example.test",
            "https://login.example.test/oidc",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    #[test]
    fn protected_resource_points_at_self() {
        let m = ProtectedResourceMetadata::from_config(&test_config());
        assert_eq!(m.resource, "https://caldav-mcp.example.test/mcp");
        // We front the IdP: authorization_servers must be our own origin so
        // claude.ai fetches our DCR-enabled metadata.
        assert_eq!(
            m.authorization_servers,
            vec!["https://caldav-mcp.example.test"]
        );
        assert!(m.bearer_methods_supported.contains(&"header"));
        assert!(m.scopes_supported.iter().any(|s| s == "openid"));
    }

    #[test]
    fn as_metadata_is_same_origin_with_jwks_on_logto() {
        let m = AuthorizationServerMetadata::from_config(&test_config());
        assert_eq!(m.issuer, "https://caldav-mcp.example.test");
        // authorize/token are on OUR origin (proxied); jwks stays on Logto.
        assert_eq!(
            m.authorization_endpoint,
            "https://caldav-mcp.example.test/authorize"
        );
        assert_eq!(m.token_endpoint, "https://caldav-mcp.example.test/token");
        assert_eq!(m.jwks_uri, "https://login.example.test/oidc/jwks");
        assert!(m.code_challenge_methods_supported.contains(&"S256"));
        // No DCR client configured in the bare test config.
        assert!(m.registration_endpoint.is_none());
    }

    #[test]
    fn as_metadata_advertises_registration_when_configured() {
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("abc123".to_owned());
        let m = AuthorizationServerMetadata::from_config(&cfg);
        assert_eq!(
            m.registration_endpoint.as_deref(),
            Some("https://caldav-mcp.example.test/register")
        );
    }

    /// RFC 7591 §2/§3.2.2: every shape of "no redirect URI" is a 400 JSON
    /// `invalid_redirect_uri`, never a 201.
    #[tokio::test]
    async fn register_without_a_redirect_uri_is_refused_as_rfc_7591_says() {
        for body in [
            None,
            Some(json!({})),
            Some(json!({"redirect_uris": []})),
            Some(json!({"redirect_uris": "https://claude.ai/api/mcp/auth_callback"})),
            Some(json!({"redirect_uris": [42]})),
        ] {
            let mut cfg = test_config();
            cfg.dcr_client_id = Some("abc123".to_owned());
            cfg.oauth_redirect_uris = vec!["https://claude.ai/api/mcp/auth_callback".to_owned()];
            let response = register(State(cfg), body.clone().map(Json))
                .await
                .into_response();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body:?}");
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["error"], "invalid_redirect_uri", "{body:?}");
            assert!(v.get("client_id").is_none(), "{v}");
        }
    }

    #[tokio::test]
    async fn register_rejects_unregistered_redirect_uri() {
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("abc123".to_owned());
        cfg.oauth_redirect_uris = vec!["https://claude.ai/api/mcp/auth_callback".to_owned()];
        let body = json!({
            "redirect_uris": ["https://attacker.example/cb"],
        });

        let response = register(State(cfg), Some(Json(body))).await.into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn register_accepts_allowlisted_redirect_uri() {
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("abc123".to_owned());
        cfg.oauth_redirect_uris = vec!["https://claude.ai/api/mcp/auth_callback".to_owned()];
        let body = json!({
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        });

        let response = register(State(cfg), Some(Json(body))).await.into_response();

        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn register_accepts_cursor_and_grok_four_uri_set_in_one_body() {
        let redirect_uris = vec![
            "cursor://anysphere.cursor-mcp/oauth/callback".to_owned(),
            "grokbot://mcp/oauth/callback".to_owned(),
            "http://localhost:8787/callback".to_owned(),
            "https://www.cursor.com/agents/mcp/oauth/callback".to_owned(),
        ];
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("uw7dfhsvg6wq0p0eavk2i".to_owned());
        cfg.oauth_redirect_uris.clone_from(&redirect_uris);
        let body = json!({ "redirect_uris": redirect_uris });

        let response = register(State(cfg), Some(Json(body))).await.into_response();

        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[test]
    fn www_authenticate_includes_resource_metadata_url() {
        let h = www_authenticate_header("https://caldav-mcp.example.test");
        assert!(h.starts_with("Bearer "));
        assert!(h.contains(
            r#"resource_metadata="https://caldav-mcp.example.test/.well-known/oauth-protected-resource/mcp""#
        ));
    }

    #[tokio::test]
    async fn register_rejection_is_an_rfc7591_json_error() {
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("abc123".to_owned());
        cfg.oauth_redirect_uris = vec!["https://claude.ai/api/mcp/auth_callback".to_owned()];
        let body = json!({ "redirect_uris": ["https://attacker.example/cb"] });

        let response = register(State(cfg), Some(Json(body))).await.into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "application/json"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "invalid_redirect_uri");
    }

    /// `ChatGPT` registers its stable callback once the server advertises RFC
    /// 9207 issuer identification; with it allowlisted, DCR succeeds and
    /// hands back the public PKCE client (`none`, no secret).
    #[tokio::test]
    async fn register_accepts_allowlisted_chatgpt_redirect_uri() {
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("abc123".to_owned());
        cfg.oauth_redirect_uris = vec![
            "https://claude.ai/api/mcp/auth_callback".to_owned(),
            "https://chatgpt.com/connector_platform_oauth_redirect".to_owned(),
        ];
        let body = json!({
            "client_name": "ChatGPT",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "client_secret_post",
        });

        let response = register(State(cfg), Some(Json(body))).await.into_response();

        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["client_id"], "abc123");
        assert_eq!(v["token_endpoint_auth_method"], "none");
        assert!(v.get("client_secret").is_none());
    }

    #[test]
    fn as_metadata_advertises_rfc9207_issuer_identification() {
        let m = AuthorizationServerMetadata::from_config(&test_config());
        assert!(m.code_challenge_methods_supported.contains(&"S256"));
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["authorization_response_iss_parameter_supported"], true);
        assert_eq!(v["issuer"], "https://caldav-mcp.example.test");
    }
}
