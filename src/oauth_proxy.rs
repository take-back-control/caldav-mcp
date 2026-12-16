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
//! - `GET /authorize` — validate and store the client's `redirect_uri`/`state`, then redirect
//!   to Logto's `/auth` with **our** callback + an opaque state, preserving
//!   everything else (PKCE `code_challenge`, `nonce`, `scope`, `resource`).
//! - `GET /oauth/callback` — Logto returns here; map the opaque state back and
//!   redirect to the client's original `redirect_uri` with the code + their
//!   state, plus `iss` = **our** issuer (RFC 9207; never Logto's, which is not
//!   ours).
//! - `POST /token` — relay the form to Logto's `/token`, rewriting
//!   allowlisted `redirect_uri` to our callback (Logto bound the code to it). PKCE verifier
//!   and the returned tokens pass through untouched — we mint nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use rand::RngCore;
use tracing::warn;
use url::Url;

use crate::oauth_redirect::is_allowed_redirect_uri;

/// How long a pending authorization (client redirect/state mapping) lives.
#[allow(unknown_lints)]
#[allow(clippy::duration_suboptimal_units)] // `from_secs` is clearer than mins here
const PENDING_TTL: Duration = Duration::from_secs(600);
/// Soft cap on concurrent pending authorizations; sweep on overflow.
const PENDING_CAP: usize = 2048;

#[derive(Clone)]
pub struct OAuthProxyState {
    inner: Arc<Inner>,
}

struct Inner {
    /// Logto OIDC base, e.g. `https://login.kampong.social/oidc`.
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
    pending: Mutex<HashMap<String, Pending>>,
}

struct Pending {
    client_redirect_uri: String,
    client_state: Option<String>,
    created: Instant,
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
                pending: Mutex::new(HashMap::new()),
            }),
        }
    }

    fn insert(&self, state: String, pending: Pending) -> bool {
        let Ok(mut g) = self.inner.pending.lock() else {
            return false;
        };
        let now = Instant::now();
        g.retain(|_, p| now.duration_since(p.created) < PENDING_TTL);
        if g.len() >= PENDING_CAP {
            return false;
        }
        g.insert(state, pending);
        true
    }

    fn take(&self, state: &str) -> Option<Pending> {
        let p = {
            let mut g = self.inner.pending.lock().ok()?;
            g.remove(state)?
        };
        if Instant::now().duration_since(p.created) >= PENDING_TTL {
            return None;
        }
        Some(p)
    }
}

fn random_state() -> String {
    let mut b = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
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
/// API resource for this proxy is `https://caldav-mcp.kampong.social`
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

/// `GET /authorize` — redirect to Logto, swapping in our callback + opaque
/// state while preserving PKCE/nonce/scope/resource.
pub async fn authorize(State(st): State<OAuthProxyState>, RawQuery(q): RawQuery) -> Response {
    let mut pairs = parse_pairs(&q.unwrap_or_default());

    let Some(client_redirect_uri) = pairs
        .iter()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v.clone())
    else {
        return (StatusCode::BAD_REQUEST, "missing redirect_uri\n").into_response();
    };
    if !is_allowed_redirect_uri(&st.inner.allowed_redirect_uris, &client_redirect_uri) {
        return (StatusCode::BAD_REQUEST, "unregistered redirect_uri\n").into_response();
    }

    let client_state = pairs
        .iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.clone());

    let proxy_state = random_state();
    if !st.insert(
        proxy_state.clone(),
        Pending {
            client_redirect_uri,
            client_state,
            created: Instant::now(),
        },
    ) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many pending authorization requests; try again later\n",
        )
            .into_response();
    }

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
        return (StatusCode::BAD_REQUEST, "missing state\n").into_response();
    };
    let Some(pending) = st.take(state) else {
        return (StatusCode::BAD_REQUEST, "unknown or expired state\n").into_response();
    };
    let Ok(mut url) = Url::parse(&pending.client_redirect_uri) else {
        return (StatusCode::BAD_REQUEST, "bad client redirect_uri\n").into_response();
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
                return (StatusCode::BAD_REQUEST, "unregistered redirect_uri\n").into_response();
            }
            saw_redirect_uri = true;
            v.clone_from(&st.inner.callback_url);
        }
    }
    apply_stalwart_resource(&mut pairs, &st.inner.stalwart_audience);
    if is_authorization_code && !saw_redirect_uri {
        return (StatusCode::BAD_REQUEST, "missing redirect_uri\n").into_response();
    }
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();

    let resp = st
        .inner
        .http
        .post(format!("{}/token", st.inner.logto_base))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await;

    match resp {
        Ok(r) => {
            let status = r.status();
            let content_type = r
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_owned();
            let bytes = r.bytes().await.unwrap_or_default();
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => {
            warn!(error = %e, "token proxy upstream error");
            (StatusCode::BAD_GATEWAY, "token endpoint upstream error\n").into_response()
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
    fn pending_roundtrip_and_expiry_guard() {
        let st = OAuthProxyState::new(
            "https://l.test/oidc",
            "https://r.test",
            vec!["https://claude.ai/cb".to_owned()],
            "https://r.test",
        );
        assert!(st.insert(
            "abc".to_owned(),
            Pending {
                client_redirect_uri: "https://claude.ai/cb".to_owned(),
                client_state: Some("xyz".to_owned()),
                created: Instant::now(),
            },
        ));
        let p = st.take("abc").expect("present");
        assert_eq!(p.client_redirect_uri, "https://claude.ai/cb");
        assert_eq!(p.client_state.as_deref(), Some("xyz"));
        // consumed
        assert!(st.take("abc").is_none());
    }

    #[test]
    fn pending_state_map_fails_closed_at_hard_cap() {
        let st = OAuthProxyState::new(
            "https://l.test/oidc",
            "https://r.test",
            vec!["https://claude.ai/cb".to_owned()],
            "https://r.test",
        );
        for i in 0..PENDING_CAP {
            assert!(st.insert(
                format!("state-{i}"),
                Pending {
                    client_redirect_uri: "https://claude.ai/cb".to_owned(),
                    client_state: None,
                    created: Instant::now(),
                },
            ));
        }
        assert!(!st.insert(
            "overflow".to_owned(),
            Pending {
                client_redirect_uri: "https://claude.ai/cb".to_owned(),
                client_state: None,
                created: Instant::now(),
            },
        ));
        assert_eq!(st.inner.pending.lock().unwrap().len(), PENDING_CAP);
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
    async fn authorize_forwards_only_allowed_redirect_uri_to_pending_state() {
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
        let pending = st.take(proxy_state).expect("pending state");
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
        const URI: &str = "https://caldav-mcp.kampong.social";
        let mut pairs = vec![(
            "resource".to_owned(),
            "https://caldav-mcp.kampong.social/mcp".to_owned(),
        )];
        apply_stalwart_resource(&mut pairs, URI);
        assert_eq!(pairs, vec![("resource".to_owned(), URI.to_owned())]);
        assert!(Url::parse(&pairs[0].1).unwrap().has_host());
        let mut pairs = vec![(
            "resource".to_owned(),
            "https://caldav-mcp.kampong.social/".to_owned(),
        )];
        apply_stalwart_resource(&mut pairs, URI);
        assert_eq!(pairs, vec![("resource".to_owned(), URI.to_owned())]);
    }

    #[test]
    fn apply_stalwart_resource_inserts_absolute_uri_when_missing() {
        const URI: &str = "https://caldav-mcp.kampong.social";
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
            "https://caldav-mcp.kampong.social/mcp".to_owned(),
        )];
        apply_stalwart_resource(&mut pairs, "stalwart");
        let resource = pairs
            .iter()
            .find(|(k, _)| k == "resource")
            .map(|(_, v)| v.as_str());
        assert_ne!(resource, Some("stalwart"));
        // refused: original client value is left untouched
        assert_eq!(resource, Some("https://caldav-mcp.kampong.social/mcp"));
    }

    #[test]
    fn random_state_is_unique_and_hex() {
        let a = random_state();
        let b = random_state();
        assert_ne!(a, b);
        assert_eq!(a.len(), 48);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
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
        let proxy_state = random_state();
        assert!(st.insert(
            proxy_state.clone(),
            Pending {
                client_redirect_uri: redirect.to_owned(),
                client_state: state.map(str::to_owned),
                created: Instant::now(),
            },
        ));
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
