//! caldav-mcp: streamable-HTTP MCP server for per-user Stalwart calendars.
//!
//! Inbound Logto JWTs are validated against JWKS and forwarded verbatim to
//! Stalwart `CalDAV`. The service is stateless and has no Basic credential path.

mod answer;
mod audit;
mod auth;
mod caldav_client;
mod config;
mod error_page;
mod fold;
mod http_log;
mod last_used;
mod logto_oidc;
mod mcp;
mod metrics;
mod missing;
mod oauth_metadata;
mod oauth_proxy;
mod oauth_redirect;
mod orders;
mod origin_allowlist;
mod rate_limit;
mod session;
mod start_page;
mod suspicious;
mod telemetry;
mod timezone;
mod token_introspect;
mod tool_access;
mod upstream;
mod views;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::{ClientJsonRpcMessage, ClientRequest};
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Serialize;
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing::info;

use crate::auth::{AccessToken, AuthState, bearer_auth};
use crate::caldav_client::CaldavClient;
use crate::config::Config;
use crate::logto_oidc::LogtoValidationClient;
use crate::mcp::CaldavMcpService;
use crate::oauth_metadata::{authorization_server_metadata, protected_resource_metadata, register};
use crate::rate_limit::{InitializeLimiter, Limiter};

/// rmcp collects a complete JSON-RPC body before decoding it, so the service
/// boundary must cap the stream first. Applies to every route. This is well
/// above normal MCP payloads.
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Below the 10 seconds `docker stop` waits before it kills the process.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(8);

/// `rmcp::service` logs the full text of tool errors at WARN, which can name
/// attendees.
const DEFAULT_LOG_FILTER: &str =
    "caldav_mcp=info,tower_http=info,axum=info,rmcp=warn,rmcp::service=error";

const BUILD_REVISION: &str = match option_env!("CALDAV_MCP_BUILD_REVISION") {
    Some(revision) => revision,
    None => "unknown",
};

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    revision: &'static str,
}

#[tokio::main]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--check-config") => return check_config(),
        Some(other) => anyhow::bail!("unknown option {other}; the only one is --check-config"),
    }
    init_tracing();
    metrics::init();
    let config = Config::from_env()?;
    timezone::install_default_timezone(&config.default_timezone);
    let bind_addr = config.bind_addr;
    let metrics_bind_addr = config.metrics_bind_addr;
    let app = build_app(config)?;

    let listener = listen(bind_addr, "CALDAV_MCP_BIND_ADDR").await?;
    info!(%bind_addr, "caldav-mcp listening (public)");

    let metrics_listener = listen(metrics_bind_addr, "CALDAV_MCP_METRICS_BIND_ADDR").await?;
    info!(%metrics_bind_addr, "caldav-mcp metrics listening (internal)");
    serve(listener, app, metrics_listener).await
}

/// Opens the port. The error names the address and the setting it comes from.
async fn listen(address: std::net::SocketAddr, setting: &str) -> Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("cannot listen on {address} ({setting})"))
}

/// Values that were left as they are in `.env.example`.
fn example_values(vars: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut names: Vec<String> = vars
        .filter(|(name, value)| {
            name.starts_with("CALDAV_MCP_")
                && (value.contains("your-domain.example") || value.starts_with("replace-with-"))
        })
        .map(|(name, _)| name)
        .collect();
    names.sort();
    names
}

/// Reads all settings, prints what they lead to and exits. Contacts nobody.
#[allow(clippy::print_stdout)]
fn check_config() -> Result<()> {
    let unchanged =
        example_values(std::env::vars_os().filter_map(|(name, value)| {
            Some((name.into_string().ok()?, value.into_string().ok()?))
        }));
    anyhow::ensure!(
        unchanged.is_empty(),
        "still set to the example value: {}",
        unchanged.join(", ")
    );
    let config = Config::from_env()?;
    let tools = CaldavMcpService::router(&config.tool_access)?.list_all();
    // Also finds mistakes that only show when the parts are put together.
    drop(build_app(config.clone())?);
    println!("Settings are valid.");
    let names = std::env::vars_os().filter_map(|(name, _)| name.into_string().ok());
    for name in config::unknown_settings(names) {
        println!("Unknown setting, ignored: {name}");
    }
    println!(
        "Address:    {}",
        oauth_metadata::mcp_resource(&config.resource_url)
    );
    println!("Sign-in:    {}", config.authorization_server);
    println!("Calendars:  {}", config.stalwart_dav_base_url);
    println!("Time zone:  {}", config.default_timezone);
    println!("Tools ({}):", tools.len());
    for tool in tools {
        let reads = tool.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true);
        println!(
            "  {} ({})",
            tool.name,
            if reads { "reads" } else { "changes data" }
        );
    }
    Ok(())
}

/// Serves until SIGTERM or SIGINT, then lets running requests finish for up
/// to [`SHUTDOWN_DRAIN`].
async fn serve(listener: TcpListener, app: Router, metrics_listener: TcpListener) -> Result<()> {
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));
    tokio::select! {
        result = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()) => result?,
        // No graceful shutdown here: an idle metrics server would drain at
        // once and end the select while tool calls are still running.
        result = axum::serve(metrics_listener, metrics_app) => result?,
        // An open SSE stream never finishes by itself.
        () = async {
            shutdown_signal().await;
            tokio::time::sleep(SHUTDOWN_DRAIN).await;
        } => {}
    }
    Ok(())
}

fn build_app(config: Config) -> Result<Router> {
    let logto = LogtoValidationClient::new(
        &config.authorization_server,
        config.accepted_token_audiences(),
    )?;
    let caldav = CaldavClient::new(
        &config.stalwart_dav_base_url,
        config.stalwart_connect_ip.as_deref(),
    )?;
    let auth_state = AuthState {
        config: config.clone(),
        logto: logto.clone(),
        last_used: last_used::LastUsedTracker::new(),
    };
    let limiter = Arc::new(
        Limiter::new(
            config.rate_limit_reads_per_min,
            config.rate_limit_writes_per_min,
        )
        .ok_or_else(|| anyhow::anyhow!("rate-limit quotas must be greater than zero"))?,
    );
    let tools = Arc::new(CaldavMcpService::router(&config.tool_access)?);
    Ok(build_router(
        config, auth_state, caldav, logto, limiter, tools,
    ))
}

fn build_router(
    config: Config,
    auth_state: AuthState,
    caldav: CaldavClient,
    logto: LogtoValidationClient,
    limiter: Arc<Limiter>,
    tools: Arc<ToolRouter<CaldavMcpService>>,
) -> Router {
    let resource_host = parse_host(&config.resource_url);
    let mut allowed_hosts = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if let Some(host) = resource_host {
        allowed_hosts.push(host);
    }

    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(CaldavMcpService::new(
                caldav.clone(),
                logto.clone(),
                Arc::clone(&limiter),
                Arc::clone(&tools),
            ))
        },
        Arc::new(session::CappedSessionManager::new()),
        StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts)
            .with_allowed_origins(config.allowed_origins.clone()),
    );

    let initialize_limiter = Arc::new(InitializeLimiter::new(
        config.initialize_refill,
        config.initialize_burst,
    ));
    let session_bindings = session::SessionIdentityBindings::new();

    let mcp_routes = Router::new()
        .nest_service("/mcp", mcp_service)
        .route("/token/introspect", get(token_introspect::handler))
        .layer(middleware::from_fn_with_state(
            initialize_limiter,
            initialize_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            session_bindings,
            session::bind_session_identity,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.clone(),
            bearer_auth,
        ))
        .with_state(auth_state);

    Router::new()
        .route(
            "/",
            get(start_page::show).with_state(start_page::StartPage::new(
                &oauth_metadata::mcp_resource(&config.resource_url),
            )),
        )
        .route("/health", get(health))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/register", post(register))
        .merge(
            Router::new()
                .route("/authorize", get(oauth_proxy::authorize))
                .route("/oauth/callback", get(oauth_proxy::callback))
                .route("/token", post(oauth_proxy::token))
                .layer(middleware::from_fn(error_page::readable))
                .with_state(oauth_proxy::OAuthProxyState::new(
                    &config.authorization_server,
                    &config.resource_url,
                    config.oauth_redirect_uris.clone(),
                    &config.stalwart_audience,
                )),
        )
        .merge(mcp_routes)
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(TraceLayer::new_for_http().make_span_with(http_log::request_span::<Body>))
        .with_state(config)
}

async fn health() -> impl IntoResponse {
    Json(HealthResponse {
        status: "healthy",
        version: env!("CARGO_PKG_VERSION"),
        revision: BUILD_REVISION,
    })
}

/// Limits new MCP sessions per identity. `server/discover` is free: it opens no
/// session, and clients send it right before `initialize`.
async fn initialize_rate_limit(
    State(limiter): State<Arc<InitializeLimiter>>,
    request: Request<Body>,
    next: Next,
) -> axum::response::Response {
    if !is_fresh_mcp_session_request(&request) {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_REQUEST_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let is_discover = is_discover_request(&body);
    let request = Request::from_parts(parts, Body::from(body));
    if is_discover {
        return next.run(request).await;
    }
    let Some(token) = request.extensions().get::<AccessToken>() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing token extension\n",
        )
            .into_response();
    };
    let Some(identity) = request
        .extensions()
        .get::<crate::logto_oidc::AuthenticatedIdentity>()
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing identity extension\n",
        )
            .into_response();
    };
    let bearer_hash = audit::token_hash(&token.0);
    if let Err(refusal) = limiter.check(&bearer_hash, Some(identity.user_id.as_str())) {
        let retry_after = refusal.retry_after_secs();
        // The only record of a refusal: auth succeeded and no tool call follows.
        // `scope` separates one token reconnecting from one identity rotating
        // tokens.
        tracing::warn!(
            status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
            method = http_log::method_class(request.method()),
            path_class = http_log::path_class(request.uri().path()),
            reason = "initialize_quota_exhausted",
            scope = refusal.scope.as_str(),
            user_hash = %audit::identity_hash(&identity.user_id),
            retry_after_seconds = retry_after,
            "refused MCP initialize: per-identity session quota exhausted"
        );
        metrics::record_initialize_refusal(refusal.scope.as_str());
        let body = serde_json::json!({
            "error": "too_many_sessions",
            "scope": refusal.scope.as_str(),
            "retry_after_seconds": retry_after,
            "message": "too many MCP sessions opened by this identity; slots refill one at a \
                        time, so retry_after_seconds is when the next one exists, not when the \
                        whole allowance returns",
        });
        let mut response = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
        if let Some(secs) = retry_after
            && let Ok(value) = axum::http::HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert("retry-after", value);
        }
        return response;
    }
    // The denominator for the refusal counter. `user_hash` stays out of metric
    // labels, where it would be unbounded cardinality.
    tracing::info!(
        user_hash = %audit::identity_hash(&identity.user_id),
        "admitted MCP initialize"
    );
    metrics::record_initialize_admitted();
    next.run(request).await
}

fn is_fresh_mcp_session_request(request: &Request<Body>) -> bool {
    // rmcp opens a new session when the header is not readable text.
    request.method() == Method::POST
        && request
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .is_none()
}

/// Decodes the body with the type rmcp uses, so both agree on the method. The
/// `Mcp-Method` header is not proof: rmcp accepts some `initialize` requests
/// whose header names another method.
fn is_discover_request(body: &[u8]) -> bool {
    matches!(
        serde_json::from_slice(body),
        Ok(ClientJsonRpcMessage::Request(request))
            if matches!(request.request, ClientRequest::DiscoverRequest(_))
    )
}

fn parse_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    (!authority.is_empty()).then(|| authority.to_owned())
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    let otel_layer = telemetry::try_build_otel_layer();
    let json_layer = std::env::var("CALDAV_MCP_LOG_FORMAT").as_deref() == Ok("json");
    let registry = tracing_subscriber::registry()
        .with(env_filter)
        .with(otel_layer);
    if json_layer {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer().compact()).init();
    }
}

#[allow(clippy::expect_used)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler at startup");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler at startup");
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM"),
        _ = sigint.recv() => info!("received SIGINT"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::SocketAddr;

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn a_taken_port_is_named_with_its_setting() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = taken.local_addr().unwrap();
        let error = listen(address, "SETTING").await.unwrap_err().to_string();
        assert_eq!(error, format!("cannot listen on {address} (SETTING)"));
    }

    #[test]
    fn example_values_are_found_by_name() {
        let vars = include_str!("../.env.example")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let own = [
            ("CALDAV_MCP_LOG_FORMAT", "json"),
            ("OTHER", "https://a.your-domain.example"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let found = super::example_values(vars.chain(own));
        for name in ["AUTHORIZATION_SERVER", "DCR_CLIENT_ID", "RESOURCE_URL"] {
            assert!(found.contains(&format!("CALDAV_MCP_{name}")), "{found:?}");
        }
        assert!(
            !found
                .iter()
                .any(|name| name.ends_with("LOG_FORMAT") || name == "OTHER")
        );
    }

    pub fn test_config() -> Config {
        Config::new(
            "https://caldav-mcp.example.test",
            "https://login.example.test/oidc",
            "https://dav.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    /// A bearer the test router treats as validated (see
    /// `LogtoValidationClient::seed_validated_token`).
    pub const TEST_BEARER: &str = "test-bearer";

    pub fn router(config: Config) -> Router {
        let logto = LogtoValidationClient::new(
            &config.authorization_server,
            config.accepted_token_audiences(),
        )
        .unwrap();
        logto.seed_validated_token(
            TEST_BEARER,
            &crate::logto_oidc::AuthenticatedIdentity {
                user_id: "test-subject".to_owned(),
                email: Some("user@example.test".to_owned()),
                name: None,
                exp: None,
            },
        );
        let caldav = CaldavClient::new(&config.stalwart_dav_base_url, None).unwrap();
        let auth_state = AuthState {
            config: config.clone(),
            logto: logto.clone(),
            last_used: crate::last_used::LastUsedTracker::new(),
        };
        let limiter = Arc::new(Limiter::new(100_000, 100_000).unwrap());
        let tools = Arc::new(CaldavMcpService::router(&config.tool_access).unwrap());
        build_router(config, auth_state, caldav, logto, limiter, tools)
    }

    #[tokio::test]
    async fn health_is_public() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["status"], "healthy");
        assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
        assert!(health["revision"].is_string());
    }

    #[tokio::test]
    async fn sigterm_lets_a_running_request_finish() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&upstream)
            .await;
        let mut config = test_config();
        config.authorization_server = upstream.uri();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, router(config), metrics_listener));
        let request = tokio::spawn(
            reqwest::Client::new()
                .post(url)
                .body("grant_type=refresh_token&refresh_token=x")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .send(),
        );
        while upstream.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert_eq!(request.await.unwrap().unwrap().status(), StatusCode::OK);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn mcp_without_token_returns_401_with_path_metadata() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(challenge.contains("oauth-protected-resource/mcp"));
    }

    #[tokio::test]
    async fn refused_bearer_gets_invalid_token_challenge() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, "Bearer not-a-jwt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        assert!(
            challenge.contains(r#"error="invalid_token""#),
            "{challenge}"
        );
    }

    #[tokio::test]
    async fn path_aware_metadata_is_public() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    fn mcp_post(session: Option<&str>, body: String) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::HOST, "caldav-mcp.example.test")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        request.body(Body::from(body)).unwrap()
    }

    /// The `_meta` keys of protocol 2026-07-28 select rmcp's session-less path
    /// whatever version they name, and a call there would run outside the
    /// session cap and session ownership. `server/discover` must look unknown,
    /// so that clients fall back to `initialize`.
    #[tokio::test]
    async fn protocol_without_sessions_is_refused() {
        let router = router(test_config());
        let response = router
            .clone()
            .oneshot(mcp_post(None, INITIALIZE_BODY.to_owned()))
            .await
            .unwrap();
        let session = response.headers()["mcp-session-id"].to_str().unwrap();
        let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let request = mcp_post(Some(session), initialized.to_owned());
        router.clone().oneshot(request).await.unwrap();

        for (method, status, code) in [
            ("server/discover", StatusCode::NOT_FOUND, -32601),
            ("tools/list", StatusCode::BAD_REQUEST, -32022),
            ("tools/call", StatusCode::BAD_REQUEST, -32022),
        ] {
            for version in ["2026-07-28", "2025-11-25"] {
                for in_session in [None, Some(session)] {
                    let body = serde_json::json!({
                        "jsonrpc": "2.0", "id": 1, "method": method,
                        "params": {"name": "whoami", "arguments": {}, "_meta": {
                            "io.modelcontextprotocol/protocolVersion": version,
                            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
                            "io.modelcontextprotocol/clientCapabilities": {},
                        }},
                    });
                    let mut request = mcp_post(in_session, body.to_string());
                    for (name, value) in [
                        ("mcp-protocol-version", version),
                        ("mcp-method", method),
                        ("mcp-name", "whoami"),
                    ] {
                        request.headers_mut().insert(name, value.parse().unwrap());
                    }
                    let response = router.clone().oneshot(request).await.unwrap();
                    let got = response.status();
                    let body = to_bytes(response.into_body(), 65536).await.unwrap();
                    let body = String::from_utf8_lossy(&body);
                    assert_eq!(got, status, "{method} {version}: {body}");
                    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(body["error"]["code"], code, "{method} {version}: {body}");
                }
            }
        }

        // The refusals above must not end the session.
        let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let request = mcp_post(Some(session), list.to_owned());
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oversized_request_is_rejected_on_every_route() {
        let mut config = test_config();
        config.dcr_client_id = Some("dcr-client".to_owned());
        for (path, content_type) in [
            ("/mcp", "application/json"),
            ("/register", "application/json"),
            ("/token", "application/x-www-form-urlencoded"),
        ] {
            let response = router(config.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header(header::CONTENT_TYPE, content_type)
                        .header(header::CONTENT_LENGTH, MAX_REQUEST_BYTES + 1)
                        .body(Body::from(vec![b'x'; MAX_REQUEST_BYTES + 1]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
    }

    pub const INITIALIZE_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"harness","version":"1"}}}"#;

    /// Status of an authenticated `initialize` carrying `origin`, if any.
    async fn initialize_status_with_origin(config: Config, origin: Option<&str>) -> StatusCode {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::HOST, "caldav-mcp.example.test")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        router(config)
            .oneshot(builder.body(Body::from(INITIALIZE_BODY)).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn unreadable_session_id_counts_as_a_new_session() {
        let mut config = test_config();
        config.initialize_burst = 1;
        let router = router(config);
        for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
            let request = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "caldav-mcp.example.test")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("mcp-session-id", b"\xff".as_slice())
                .body(Body::from(INITIALIZE_BODY))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
        }
    }

    /// Clients that probe with `server/discover` need one slot per connect. The
    /// body decides, so an `initialize` cannot pass as a probe.
    #[tokio::test]
    async fn discover_does_not_use_an_initialize_slot() {
        let mut config = test_config();
        config.initialize_burst = 2;
        let router = router(config);
        let discover = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "server/discover",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {},
            }},
        });
        for expected in [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let mut probe = mcp_post(None, discover.to_string());
            let mut init = mcp_post(None, INITIALIZE_BODY.to_owned());
            for request in [&mut probe, &mut init] {
                let method = header::HeaderValue::from_static("server/discover");
                request.headers_mut().insert("mcp-method", method);
            }
            let version = header::HeaderValue::from_static("2026-07-28");
            probe.headers_mut().insert("mcp-protocol-version", version);
            let response = router.clone().oneshot(probe).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            let response = router.clone().oneshot(init).await.unwrap();
            assert_eq!(response.status(), expected);
        }
    }

    /// MCP transport: servers MUST validate `Origin`. Non-browser clients
    /// send none and must still pass.
    #[tokio::test]
    async fn mcp_without_origin_passes() {
        assert_eq!(
            initialize_status_with_origin(test_config(), None).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn mcp_from_allowed_origin_passes() {
        // The default list holds the public URL's origin.
        assert_eq!(
            initialize_status_with_origin(test_config(), Some("https://caldav-mcp.example.test"))
                .await,
            StatusCode::OK
        );
        let mut config = test_config();
        config.allowed_origins =
            crate::origin_allowlist::parse_allowed_origins("https://app.example.test").unwrap();
        assert_eq!(
            initialize_status_with_origin(config, Some("https://app.example.test")).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn mcp_from_foreign_origin_is_403() {
        assert_eq!(
            initialize_status_with_origin(test_config(), Some("https://evil.example.test")).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod log_hygiene_tests {
    //! Every request input carries a sentinel; none may reach the log, at
    //! any level, while the app rejects (401, 429, 400) and serves requests.
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    use super::tests::{INITIALIZE_BODY, TEST_BEARER, test_config};
    use super::*;

    const SENTINEL: &str = "sntl7q";

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Serializes tests that install a capturing subscriber. The extra dispatch
    /// matters: with only one alive, tracing lets a parallel test without a
    /// subscriber switch a call site off for every thread.
    async fn capture_lock() -> (tokio::sync::MutexGuard<'static, ()>, tracing::Dispatch) {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let guard = LOCK.lock().await;
        (
            guard,
            tracing::Dispatch::new(tracing_subscriber::registry()),
        )
    }

    fn with_sentinels(mut rb: axum::http::request::Builder) -> axum::http::request::Builder {
        rb = rb
            .header(header::HOST, "caldav-mcp.example.test")
            .header(header::COOKIE, format!("session={SENTINEL}-cookie"))
            .header(header::USER_AGENT, format!("{SENTINEL}-agent"))
            .header("mcp-session-id-x", format!("{SENTINEL}-hdr"));
        rb
    }

    fn app() -> Router {
        let mut cfg = test_config();
        cfg.initialize_burst = 1;
        cfg.dcr_client_id = Some("dcr-client".to_owned());
        cfg.oauth_redirect_uris = vec!["https://client.example.test/cb".to_owned()];
        super::tests::router(cfg)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one scenario: every rejection path in turn
    async fn no_request_secret_reaches_the_log() {
        let _capture = capture_lock().await;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new("trace"))
            .with(fmt::layer().json().with_writer(cap.clone()));
        let guard = tracing::subscriber::set_default(sub);

        let mut statuses = Vec::new();

        // 401: no credential, sentinels everywhere else.
        let r = app()
            .oneshot(
                with_sentinels(Request::builder().method("POST"))
                    .uri(format!("/mcp?code={SENTINEL}-query"))
                    .body(Body::from(format!("{{\"x\":\"{SENTINEL}-body\"}}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        statuses.push(r.status());

        // 401: presented credential refused.
        for auth in [format!("Bearer {SENTINEL}-bearer")] {
            let r = app()
                .oneshot(
                    with_sentinels(Request::builder().method("POST"))
                        .uri(format!("/mcp?token={SENTINEL}-query"))
                        .header(header::AUTHORIZATION, auth)
                        .body(Body::from(format!("{SENTINEL}-body")))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(r.status());
        }

        // OAuth endpoints carrying codes, state and redirect URIs.
        for (method, uri, body) in [
            (
                "GET",
                format!("/oauth/callback?code={SENTINEL}-code&state={SENTINEL}-state"),
                String::new(),
            ),
            (
                "GET",
                format!(
                    "/authorize?response_type=code&client_id=dcr-client&state={SENTINEL}-state\
                     &redirect_uri=https%3A%2F%2F{SENTINEL}.example.test%2Fcb"
                ),
                String::new(),
            ),
            (
                "POST",
                "/token".to_owned(),
                format!(
                    "grant_type=authorization_code&code={SENTINEL}-code\
                     &redirect_uri=https%3A%2F%2F{SENTINEL}.example.test%2Fcb"
                ),
            ),
            (
                "POST",
                "/register".to_owned(),
                format!("{{\"redirect_uris\":[\"https://{SENTINEL}.example.test/cb\"]}}"),
            ),
        ] {
            let content_type = if uri == "/register" {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            let r = app()
                .oneshot(
                    with_sentinels(Request::builder().method(method))
                        .uri(uri)
                        .header(header::CONTENT_TYPE, content_type)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(r.status());
        }

        // 429: authenticated initializes until the session quota refuses.
        let router = app();
        let mut throttled = false;
        for _ in 0..3 {
            let r = router
                .clone()
                .oneshot(
                    with_sentinels(Request::builder().method("POST"))
                        .uri(format!("/mcp?k={SENTINEL}-query"))
                        .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ACCEPT, "application/json, text/event-stream")
                        .body(Body::from(INITIALIZE_BODY))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                throttled = true;
                break;
            }
        }
        drop(guard);

        assert!(
            throttled,
            "the initialize quota must refuse within its capacity"
        );
        assert_eq!(
            &statuses[..2],
            &[StatusCode::UNAUTHORIZED; 2],
            "{statuses:?}"
        );
        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("\"reason\":\"missing_credential\"")
                && text.contains("\"reason\":\"token_rejected\"")
                && text.contains("\"reason\":\"initialize_quota_exhausted\""),
            "each rejection logs one fixed-field WARN line:\n{text}"
        );
        let leaked: Vec<&str> = text
            .lines()
            .filter(|l| l.to_ascii_lowercase().contains(SENTINEL))
            .collect();
        assert!(
            leaked.is_empty(),
            "sentinel reached the log:\n{}",
            leaked.join("\n")
        );
    }

    /// Tool errors quote the caller's input and attendee addresses.
    #[tokio::test]
    async fn default_filter_keeps_tool_errors_out_of_the_log() {
        let _capture = capture_lock().await;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new(DEFAULT_LOG_FILTER))
            .with(fmt::layer().with_writer(cap.clone()));
        let _guard = tracing::subscriber::set_default(sub);

        let router = app();
        let mut session = None;
        let mut answer = String::new();
        for body in [
            INITIALIZE_BODY.to_owned(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"list_events","arguments":{{"calendar_href":"https://dav.example.test/dav/cal/u/c/","start":"{SENTINEL}","end":"{SENTINEL}"}}}}}}"#
            ),
        ] {
            let mut request = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "caldav-mcp.example.test")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream");
            if let Some(id) = session.clone() {
                request = request.header("mcp-session-id", id);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            session = session.or_else(|| response.headers().get("mcp-session-id").cloned());
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            answer = String::from_utf8(bytes.to_vec()).unwrap();
        }

        assert!(answer.contains(SENTINEL), "the tool must fail: {answer}");
        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("list_events"), "no audit line:\n{text}");
        // One hash per user on the introspect, initialize and tool_call lines.
        assert!(text.contains(&audit::identity_hash("test-subject")));
        assert!(!text.contains(&audit::identity_hash("user@example.test")));
        assert!(!text.contains(SENTINEL), "sentinel in the log:\n{text}");
    }
}
