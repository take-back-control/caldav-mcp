//! Transparent OAuth 2.0 proxy fronting Logto.
//!
//! claude.ai's connector requires the authorization server's `authorize` and
//! `token` endpoints to be **same-origin as the issuer** (a mix-up-attack
//! defense in the MCP auth spec). Logto lives on a different origin, so a
//! metadata document that points `authorization_endpoint` at Logto is rejected
//! and the connector never redirects the user to log in.
//!
//! So we proxy on our own origin and broker to Logto. Because Logto sees only
//! our callback URL, we must enforce the client redirect URI allowlist before
//! forwarding the flow:
//! - `GET /authorize` — validate the client's `redirect_uri`, sign it and their
//!   `state` into our own state, then redirect to Logto's `/auth` with **our**
//!   callback + that signed state, preserving everything else
//!   (PKCE `code_challenge`, `nonce`, `scope`, `resource`).
//! - `GET /oauth/callback` — Logto returns here; verify the signed state and
//!   redirect to the client's original `redirect_uri` with the code + their
//!   state, plus `iss` = **our** issuer (RFC 9207; never Logto's, which is not
//!   ours).
//! - `POST /token` — relay the form to Logto's `/token`, rewriting
//!   allowlisted `redirect_uri` to our callback (Logto bound the code to it). PKCE verifier
//!   and the returned tokens pass through untouched — we mint nothing.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, get_current_timestamp,
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use crate::oauth_redirect::is_allowed_redirect_uri;

/// How long a login may take between `/authorize` and `/oauth/callback`.
const LOGIN_TTL_SECS: u64 = 600;
/// The client's state travels in the URL inside ours, so keep it short.
const MAX_CLIENT_STATE_BYTES: usize = 4096;

#[derive(Clone)]
pub struct OAuthProxyState {
    inner: Arc<Inner>,
}

struct Inner {
    /// Logto OIDC base, e.g. `https://login.example.org/oidc`.
    logto_base: String,
    /// Our own callback, `{resource_url}/oauth/callback`.
    callback_url: String,
    /// The RFC 8414 issuer we advertise (the bare origin). Echoed as `iss` in
    /// every authorization response we send back to a client (RFC 9207).
    issuer: String,
    http: reqwest::Client,
    allowed_redirect_uris: Vec<String>,
    /// Forced RFC 8707 `resource` sent to Logto. Must be an absolute URI
    /// (Logto API resource indicator). Never the bare string `stalwart`.
    stalwart_audience: String,
    /// Random per process: a restart drops logins in progress.
    state_key: [u8; 32],
}

/// Carried through the provider as our `state`, signed as an HS256 JWT, so an
/// anonymous `/authorize` request leaves nothing behind on this server.
#[derive(Serialize, Deserialize)]
struct Pending {
    client_redirect_uri: String,
    client_state: Option<String>,
    exp: u64,
}

impl OAuthProxyState {
    pub fn new(
        logto_base: &str,
        resource_url: &str,
        allowed_redirect_uris: Vec<String>,
        stalwart_audience: impl Into<String>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("caldav-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                logto_base: logto_base.trim_end_matches('/').to_owned(),
                callback_url: format!("{}/oauth/callback", resource_url.trim_end_matches('/')),
                issuer: resource_url.trim_end_matches('/').to_owned(),
                http,
                allowed_redirect_uris,
                stalwart_audience: stalwart_audience.into(),
                state_key: rand::random(),
            }),
        }
    }

    fn sign_state(&self, pending: &Pending) -> jsonwebtoken::errors::Result<String> {
        let key = EncodingKey::from_secret(&self.inner.state_key);
        jsonwebtoken::encode(&Header::new(Algorithm::HS256), pending, &key)
    }

    fn verify_state(&self, state: &str) -> Option<Pending> {
        let key = DecodingKey::from_secret(&self.inner.state_key);
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        let data = jsonwebtoken::decode(state, &key, &validation).ok()?;
        Some(data.claims)
    }
}

/// RFC 6749 §5.2 error body: `{"error", "error_description"}` as JSON, never
/// cached. `description` is fixed text, never request data.
fn oauth_error(status: StatusCode, error: &'static str, description: &'static str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": description });
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn parse_pairs(q: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(q.as_bytes())
        .into_owned()
        .collect()
}

/// Force the RFC 8707 `resource` we send to Logto to an absolute URI.
///
/// Clients send `{origin}` or `{origin}/mcp` (RFC 9728 advertised
/// resource). Logto requires an absolute URI (RFC 8707) and rejects
/// the bare API name `stalwart` with `invalid_target`. The live Logto
/// API resource for this proxy is `https://caldav-mcp.example.org`
/// (the origin). RFC 9728 metadata stays `{origin}/mcp`; only the
/// Logto `resource` parameter is rewritten.
///
/// A non-URI `stalwart_audience` (including `stalwart`) is refused: we
/// never emit it.
fn apply_stalwart_resource(pairs: &mut Vec<(String, String)>, stalwart_audience: &str) {
    if !crate::config::is_absolute_http_uri(stalwart_audience) {
        return;
    }
    let mut saw = false;
    for (k, v) in pairs.iter_mut() {
        if k == "resource" {
            stalwart_audience.clone_into(v);
            saw = true;
        }
    }
    if !saw {
        pairs.push(("resource".to_owned(), stalwart_audience.to_owned()));
    }
}

/// `GET /authorize` — redirect to Logto, swapping in our callback + signed
/// state while preserving PKCE/nonce/scope/resource.
pub async fn authorize(State(st): State<OAuthProxyState>, RawQuery(q): RawQuery) -> Response {
    let mut pairs = parse_pairs(&q.unwrap_or_default());

    let Some(client_redirect_uri) = pairs
        .iter()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v.clone())
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required",
        );
    };
    if !is_allowed_redirect_uri(&st.inner.allowed_redirect_uris, &client_redirect_uri) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not registered with this server",
        );
    }

    let client_state = pairs
        .iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.clone());
    if client_state
        .as_ref()
        .is_some_and(|state| state.len() > MAX_CLIENT_STATE_BYTES)
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "state is too large",
        );
    }

    let Ok(proxy_state) = st.sign_state(&Pending {
        client_redirect_uri,
        client_state,
        exp: get_current_timestamp() + LOGIN_TTL_SECS,
    }) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not start the login",
        );
    };

    let mut saw_state = false;
    for (k, v) in &mut pairs {
        if k == "redirect_uri" {
            v.clone_from(&st.inner.callback_url);
        } else if k == "state" {
            v.clone_from(&proxy_state);
            saw_state = true;
        }
    }
    if !saw_state {
        pairs.push(("state".to_owned(), proxy_state));
    }
    apply_stalwart_resource(&mut pairs, &st.inner.stalwart_audience);

    let qs = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    Redirect::to(&format!("{}/auth?{}", st.inner.logto_base, qs)).into_response()
}

/// `GET /oauth/callback` — Logto redirects here; bounce back to the client's
/// original `redirect_uri` with their state (not Logto's `iss`).
pub async fn callback(State(st): State<OAuthProxyState>, RawQuery(q): RawQuery) -> Response {
    let pairs: HashMap<String, String> = parse_pairs(&q.unwrap_or_default()).into_iter().collect();

    let Some(state) = pairs.get("state") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "state is required",
        );
    };
    let Some(pending) = st.verify_state(state) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "unknown or expired state",
        );
    };
    let Ok(mut url) = Url::parse(&pending.client_redirect_uri) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client redirect_uri is not a valid URL",
        );
    };

    {
        let mut qp = url.query_pairs_mut();
        if let Some(code) = pairs.get("code") {
            qp.append_pair("code", code);
        }
        if let Some(err) = pairs.get("error") {
            qp.append_pair("error", err);
        }
        if let Some(desc) = pairs.get("error_description") {
            qp.append_pair("error_description", desc);
        }
        if let Some(cs) = &pending.client_state {
            qp.append_pair("state", cs);
        }
        // RFC 9207: name the issuer on success *and* on error. The metadata
        // advertises `authorization_response_iss_parameter_supported`, and
        // ChatGPT rejects a response that omits it or names another issuer.
        // Logto's own `iss` is never forwarded.
        qp.append_pair("iss", &st.inner.issuer);
    }
    Redirect::to(url.as_str()).into_response()
}

/// `POST /token` — relay the code/refresh exchange to Logto, rewriting
/// `redirect_uri` to our callback so it matches what Logto saw at `/authorize`.
pub async fn token(State(st): State<OAuthProxyState>, body: String) -> Response {
    let mut pairs = parse_pairs(&body);
    let is_authorization_code = pairs
        .iter()
        .any(|(k, v)| k == "grant_type" && v == "authorization_code");
    let mut saw_redirect_uri = false;
    for (k, v) in &mut pairs {
        if k == "redirect_uri" {
            if !is_allowed_redirect_uri(&st.inner.allowed_redirect_uris, v) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri is not registered with this server",
                );
            }
            saw_redirect_uri = true;
            v.clone_from(&st.inner.callback_url);
        }
    }
    apply_stalwart_resource(&mut pairs, &st.inner.stalwart_audience);
    if is_authorization_code && !saw_redirect_uri {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required for authorization_code",
        );
    }
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();

    let relayed = async {
        let r = st
            .inner
            .http
            .post(format!("{}/token", st.inner.logto_base))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await?;
        let status = r.status();
        let content_type = r
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_owned();
        Ok::<_, reqwest::Error>((status, content_type, r.bytes().await?))
    };

    match relayed.await {
        Ok((status, content_type, bytes)) => {
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                // RFC 6749 §5.1: token responses must not be stored by
                // browsers or intermediary caches. Reassert these because
                // this proxy reconstructs, rather than forwards, the upstream
                // response headers.
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::PRAGMA, "no-cache")
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => {
            warn!(error = %e, "token proxy upstream error");
            oauth_error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "token endpoint upstream error",
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn callback_url_derived_from_resource() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc/",
            "https://caldav-mcp.example.test",
            vec!["https://claude.ai/cb".to_owned()],
            "https://caldav-mcp.example.test",
        );
        assert_eq!(
            st.inner.callback_url,
            "https://caldav-mcp.example.test/oauth/callback"
        );
        assert_eq!(st.inner.logto_base, "https://login.example.test/oidc");
    }

    #[test]
    fn state_is_accepted_only_unexpired_and_signed_by_this_process() {
        let st = proxy_state("https://l.test/oidc");
        let pending = |exp| Pending {
            client_redirect_uri: "https://claude.ai/cb".to_owned(),
            client_state: Some("xyz".to_owned()),
            exp,
        };
        let now = get_current_timestamp();
        let state = st.sign_state(&pending(now + 60)).unwrap();
        let p = st.verify_state(&state).expect("valid");
        assert_eq!(p.client_redirect_uri, "https://claude.ai/cb");
        assert_eq!(p.client_state.as_deref(), Some("xyz"));

        let other = proxy_state("https://l.test/oidc");
        assert!(other.verify_state(&state).is_none());
        let expired = st.sign_state(&pending(now - 1)).unwrap();
        assert!(st.verify_state(&expired).is_none());
    }

    #[tokio::test]
    async fn authorize_rejects_unregistered_redirect_uri() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://caldav-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            "https://caldav-mcp.example.test",
        );

        let response = authorize(
            State(st),
            RawQuery(Some(
                "client_id=abc&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb&response_type=code"
                    .to_owned(),
            )),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn authorize_signs_the_allowed_redirect_uri_into_the_state() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://caldav-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            "https://caldav-mcp.example.test",
        );

        let response = authorize(
            State(st.clone()),
            RawQuery(Some(
                "client_id=abc&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&state=client-state&resource=https%3A%2F%2Fcaldav-mcp.example.test%2F"
                    .to_owned(),
            )),
        )
        .await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("redirect location")
            .to_str()
            .unwrap();
        let upstream = Url::parse(location).unwrap();
        let params: HashMap<String, String> = upstream.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some("https://caldav-mcp.example.test/oauth/callback")
        );
        let resource = params.get("resource").map(String::as_str);
        assert_eq!(resource, Some("https://caldav-mcp.example.test"));
        let parsed = Url::parse(resource.unwrap()).unwrap();
        assert!(parsed.scheme() == "https" && parsed.host_str().is_some());
        assert_ne!(resource, Some("stalwart"));
        let proxy_state = params.get("state").expect("proxy state");
        let pending = st.verify_state(proxy_state).expect("signed state");
        assert_eq!(
            pending.client_redirect_uri,
            "https://claude.ai/api/mcp/auth_callback"
        );
        assert_eq!(pending.client_state.as_deref(), Some("client-state"));
    }

    #[tokio::test]
    async fn token_rejects_unregistered_authorization_code_redirect_uri() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://caldav-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            "https://caldav-mcp.example.test",
        );

        let response = token(
            State(st),
            "grant_type=authorization_code&code=abc&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb&code_verifier=v"
                .to_owned(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_rejects_missing_authorization_code_redirect_uri() {
        let st = OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://caldav-mcp.example.test",
            vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            "https://caldav-mcp.example.test",
        );

        let response = token(
            State(st),
            "grant_type=authorization_code&code=abc&code_verifier=v".to_owned(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn apply_stalwart_resource_rewrites_origin_and_mcp_path_to_absolute_uri() {
        const URI: &str = "https://caldav-mcp.example.org";
        let mut pairs = vec![(
            "resource".to_owned(),
            "https://caldav-mcp.example.org/mcp".to_owned(),
        )];
        apply_stalwart_resource(&mut pairs, URI);
        assert_eq!(pairs, vec![("resource".to_owned(), URI.to_owned())]);
        assert!(Url::parse(&pairs[0].1).unwrap().has_host());
        let mut pairs = vec![(
            "resource".to_owned(),
            "https://caldav-mcp.example.org/".to_owned(),
        )];
        apply_stalwart_resource(&mut pairs, URI);
        assert_eq!(pairs, vec![("resource".to_owned(), URI.to_owned())]);
    }

    #[test]
    fn apply_stalwart_resource_inserts_absolute_uri_when_missing() {
        const URI: &str = "https://caldav-mcp.example.org";
        let mut pairs = vec![("scope".to_owned(), "openid".to_owned())];
        apply_stalwart_resource(&mut pairs, URI);
        assert_eq!(
            pairs,
            vec![
                ("scope".to_owned(), "openid".to_owned()),
                ("resource".to_owned(), URI.to_owned()),
            ]
        );
        assert_ne!(pairs[1].1.as_str(), "stalwart");
        assert!(Url::parse(&pairs[1].1).is_ok());
    }

    #[test]
    fn apply_stalwart_resource_never_sends_bare_stalwart() {
        let mut pairs = vec![(
            "resource".to_owned(),
            "https://caldav-mcp.example.org/mcp".to_owned(),
        )];
        apply_stalwart_resource(&mut pairs, "stalwart");
        let resource = pairs
            .iter()
            .find(|(k, _)| k == "resource")
            .map(|(_, v)| v.as_str());
        assert_ne!(resource, Some("stalwart"));
        // refused: original client value is left untouched
        assert_eq!(resource, Some("https://caldav-mcp.example.org/mcp"));
    }

    fn proxy_state(logto: &str) -> OAuthProxyState {
        OAuthProxyState::new(
            logto,
            "https://caldav-mcp.example.test",
            vec!["https://claude.ai/cb".to_owned()],
            "https://caldav-mcp.example.test",
        )
    }

    /// Status and RFC 6749 §5.2 `error` of a JSON error response.
    async fn oauth_error_of(response: Response) -> (StatusCode, String) {
        let status = response.status();
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["error_description"].is_string(), "{v}");
        (status, v["error"].as_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn authorize_rejects_oversized_client_state() {
        let query = format!(
            "redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&state={}",
            "a".repeat(MAX_CLIENT_STATE_BYTES + 1)
        );
        let r = authorize(
            State(proxy_state("https://login.example.test/oidc")),
            RawQuery(Some(query)),
        )
        .await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_request".to_owned())
        );
    }

    #[tokio::test]
    async fn authorize_and_token_errors_are_rfc6749_json() {
        let st = proxy_state("https://login.example.test/oidc");
        let r = authorize(State(st.clone()), RawQuery(Some("client_id=a".to_owned()))).await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_request".to_owned())
        );
        let r = token(
            State(st.clone()),
            "grant_type=authorization_code&code=c&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"
                .to_owned(),
        )
        .await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_grant".to_owned())
        );
        let r = token(State(st), "grant_type=authorization_code&code=c".to_owned()).await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_REQUEST, "invalid_request".to_owned())
        );
    }

    #[tokio::test]
    async fn token_response_is_never_cacheable() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "redacted"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let response = token(
            State(proxy_state(&server.uri())),
            "grant_type=refresh_token&refresh_token=opaque".to_owned(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    }

    #[tokio::test]
    async fn token_response_that_breaks_off_is_a_502() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", upstream.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let _ = socket.read(&mut [0; 4096]).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{")
                .await
                .unwrap();
        });
        let r = token(
            State(proxy_state(&base)),
            "grant_type=refresh_token&refresh_token=opaque".to_owned(),
        )
        .await;
        assert_eq!(
            oauth_error_of(r).await,
            (StatusCode::BAD_GATEWAY, "server_error".to_owned())
        );
    }

    fn iss_test_state() -> OAuthProxyState {
        OAuthProxyState::new(
            "https://login.example.test/oidc",
            "https://caldav-mcp.example.test/",
            vec![
                "https://claude.ai/api/mcp/auth_callback".to_owned(),
                "https://chatgpt.com/connector_platform_oauth_redirect".to_owned(),
            ],
            "https://caldav-mcp.example.test",
        )
    }

    async fn callback_params(
        st: &OAuthProxyState,
        redirect: &str,
        state: Option<&str>,
        upstream: &str,
    ) -> Vec<(String, String)> {
        let proxy_state = st
            .sign_state(&Pending {
                client_redirect_uri: redirect.to_owned(),
                client_state: state.map(str::to_owned),
                exp: get_current_timestamp() + LOGIN_TTL_SECS,
            })
            .unwrap();
        let response = callback(
            State(st.clone()),
            RawQuery(Some(format!("{upstream}&state={proxy_state}"))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("redirect location")
            .to_str()
            .unwrap()
            .to_owned();
        let url = Url::parse(&location).unwrap();
        assert!(location.starts_with(redirect));
        url.query_pairs().into_owned().collect()
    }

    /// RFC 9207 / `OpenAI` Apps SDK: every authorization response, success or
    /// error, carries exactly one `iss`, equal to the advertised issuer.
    #[tokio::test]
    async fn callback_names_our_issuer_on_success() {
        let st = iss_test_state();
        let params = callback_params(
            &st,
            "https://chatgpt.com/connector_platform_oauth_redirect",
            Some("client-state"),
            "code=upstream-code&iss=https%3A%2F%2Flogin.example.test%2Foidc",
        )
        .await;
        let iss: Vec<&str> = params
            .iter()
            .filter(|(k, _)| k == "iss")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(iss, vec!["https://caldav-mcp.example.test"]);
        assert!(params.contains(&("code".to_owned(), "upstream-code".to_owned())));
        assert!(params.contains(&("state".to_owned(), "client-state".to_owned())));
    }

    #[tokio::test]
    async fn callback_names_our_issuer_on_error() {
        let st = iss_test_state();
        let params: HashMap<String, String> = callback_params(
            &st,
            "https://claude.ai/api/mcp/auth_callback",
            None,
            "error=access_denied",
        )
        .await
        .into_iter()
        .collect();
        assert_eq!(
            params.get("error").map(String::as_str),
            Some("access_denied")
        );
        assert_eq!(
            params.get("iss").map(String::as_str),
            Some("https://caldav-mcp.example.test")
        );
        assert!(!params.contains_key("code"));
    }
}
