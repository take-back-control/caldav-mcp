//! caldav-mcp: streamable-HTTP MCP server for per-user Stalwart calendars.
//!
//! Inbound Logto JWTs are validated against JWKS and forwarded verbatim to
//! Stalwart `CalDAV`. The service is stateless and has no Basic credential path.

mod audit;
mod auth;
mod caldav_client;
mod config;
mod last_used;
mod logto_oidc;
mod mcp;
mod metrics;
mod oauth_metadata;
mod oauth_proxy;
mod oauth_redirect;
mod rate_limit;
mod session;
mod sharing;
mod telemetry;
mod token_introspect;

use std::sync::Arc;

use anyhow::Result;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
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
/// boundary must cap the stream first. This is well above normal MCP payloads.
const MAX_MCP_REQUEST_BYTES: usize = 2 * 1024 * 1024;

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
    init_tracing();
    metrics::init();
    let config = Config::from_env()?;
    let bind_addr = config.bind_addr;
    let metrics_bind_addr = config.metrics_bind_addr;
    let app = build_app(config)?;

    let listener = TcpListener::bind(bind_addr).await?;
    info!(%bind_addr, "caldav-mcp listening (public)");

    let metrics_listener = TcpListener::bind(metrics_bind_addr).await?;
    info!(%metrics_bind_addr, "caldav-mcp metrics listening (internal)");
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));

    tokio::select! {
        result = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()) => {
            result?;
        }
        result = axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(shutdown_signal()) => {
            result?;
        }
        () = shutdown_signal() => {}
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
    Ok(build_router(config, auth_state, caldav, logto, limiter))
}

fn build_router(
    config: Config,
    auth_state: AuthState,
    caldav: CaldavClient,
    logto: LogtoValidationClient,
    limiter: Arc<Limiter>,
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
            ))
        },
        Arc::new(session::CappedSessionManager::new()),
        StreamableHttpServerConfig::default().with_allowed_hosts(allowed_hosts),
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
        .layer(RequestBodyLimitLayer::new(MAX_MCP_REQUEST_BYTES))
        .with_state(auth_state);

    Router::new()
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
                .with_state(oauth_proxy::OAuthProxyState::new(
                    &config.authorization_server,
                    &config.resource_url,
                    config.oauth_redirect_uris.clone(),
                    &config.stalwart_audience,
                )),
        )
        .merge(mcp_routes)
        .layer(TraceLayer::new_for_http())
        .with_state(config)
}

async fn health() -> impl IntoResponse {
    Json(HealthResponse {
        status: "healthy",
        version: env!("CARGO_PKG_VERSION"),
        revision: BUILD_REVISION,
    })
}

async fn initialize_rate_limit(
    State(limiter): State<Arc<InitializeLimiter>>,
    request: Request<Body>,
    next: Next,
) -> axum::response::Response {
    if !is_fresh_mcp_session_request(&request) {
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
        // The only record that this branch was taken. Until this line existed,
        // a user hitting the limit produced no server-side evidence at all:
        // auth succeeded, no tool call followed, and the gap between them was
        // the whole diagnosis. It is also why a 429 from the connector's own
        // proxy could not be told apart from one of ours. `scope` separates
        // one token reconnecting from one identity rotating tokens, and
        // `user_hash` separates two people on the same server in one grep.
        tracing::warn!(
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
    // The denominator. Without it the refusal counter can say how often an
    // identity was turned away and not out of how many attempts, which is the
    // question the refusal counter was added to investigate. `user_hash` keeps
    // the per-identity count out of metric labels, where it would be unbounded
    // cardinality.
    tracing::info!(
        user_hash = %audit::identity_hash(&identity.user_id),
        "admitted MCP initialize"
    );
    metrics::record_initialize_admitted();
    next.run(request).await
}

fn is_fresh_mcp_session_request(request: &Request<Body>) -> bool {
    request.method() == Method::POST && request.headers().get("mcp-session-id").is_none()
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

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("caldav_mcp=info,tower_http=info,axum=info,rmcp=warn"));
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

    fn test_config() -> Config {
        Config::new(
            "https://caldav-mcp.example.test",
            "https://login.example.test/oidc",
            "https://dav.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    fn router(config: Config) -> Router {
        let logto = LogtoValidationClient::new(
            &config.authorization_server,
            config.accepted_token_audiences(),
        )
        .unwrap();
        let caldav = CaldavClient::new(&config.stalwart_dav_base_url, None).unwrap();
        let auth_state = AuthState {
            config: config.clone(),
            logto: logto.clone(),
            last_used: crate::last_used::LastUsedTracker::new(),
        };
        let limiter = Arc::new(Limiter::new(100_000, 100_000).unwrap());
        build_router(config, auth_state, caldav, logto, limiter)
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

    #[tokio::test]
    async fn oversized_mcp_request_is_rejected_before_buffering() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::CONTENT_LENGTH, MAX_MCP_REQUEST_BYTES + 1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
