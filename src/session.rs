//! Bounds and binds MCP sessions.
//!
//! * [`CappedSessionManager`] wraps `rmcp`'s `LocalSessionManager` and refuses
//!   a new session once [`MAX_SESSIONS`] are live. The refused `initialize`
//!   gets an HTTP 500. Idle sessions end after [`SESSION_KEEP_ALIVE`].
//! * [`bind_session_identity`] lets only the user who opened a session use it.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures::Stream;
use rmcp::model::{ClientJsonRpcMessage, ServerJsonRpcMessage};
use rmcp::transport::streamable_http_server::session::{
    RestoreOutcome, ServerSseMessage, SessionId, SessionManager,
    local::{LocalSessionManager, LocalSessionManagerError, SessionTransport},
};
use tracing::warn;

use crate::logto_oidc::AuthenticatedIdentity;

/// Maximum number of live MCP sessions. A client uses one or two, so this
/// covers all expected users and a reconnect storm while bounding memory.
pub const MAX_SESSIONS: usize = 2048;

/// Idle timeout of a session. Longer than rmcp's 5 minutes, because clients can
/// pause that long within a conversation and some do not recover when their
/// session is gone.
// `from_secs` not `from_mins`: the unit constructors are unstable on 1.93.
#[allow(unknown_lints, clippy::duration_suboptimal_units)]
pub const SESSION_KEEP_ALIVE: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug)]
struct BoundIdentity {
    user_id: String,
    last_seen: Instant,
}

/// Associates every live MCP session id with the verified token subject that
/// created it. The rmcp manager intentionally treats session ids as bearer
/// capabilities; this additional boundary prevents a leaked id from being
/// used with a different valid account token.
#[derive(Clone, Debug, Default)]
pub struct SessionIdentityBindings {
    inner: Arc<RwLock<HashMap<String, BoundIdentity>>>,
}

impl SessionIdentityBindings {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn bind(&self, session_id: &str, user_id: &str) {
        let mut bindings = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        bindings.retain(|_, bound| now.duration_since(bound.last_seen) < SESSION_KEEP_ALIVE);
        if bindings.len() >= MAX_SESSIONS
            && let Some(oldest) = bindings
                .iter()
                .min_by_key(|(_, bound)| bound.last_seen)
                .map(|(id, _)| id.clone())
        {
            bindings.remove(&oldest);
        }
        bindings.insert(
            session_id.to_owned(),
            BoundIdentity {
                user_id: user_id.to_owned(),
                last_seen: now,
            },
        );
    }

    fn authorize(&self, session_id: &str, user_id: &str) -> bool {
        let mut bindings = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let Some(bound) = bindings.get_mut(session_id) else {
            drop(bindings);
            return false;
        };
        if now.duration_since(bound.last_seen) >= SESSION_KEEP_ALIVE {
            bindings.remove(session_id);
            drop(bindings);
            return false;
        }
        if bound.user_id != user_id {
            drop(bindings);
            return false;
        }
        bound.last_seen = now;
        drop(bindings);
        true
    }

    fn remove(&self, session_id: &str) {
        let mut bindings = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        bindings.remove(session_id);
    }
}

/// Enforce session ownership after bearer authentication and before rmcp sees
/// the request. A 404 is used for mismatches so session ids are not an account
/// membership oracle.
pub async fn bind_session_identity(
    State(bindings): State<SessionIdentityBindings>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(identity) = request.extensions().get::<AuthenticatedIdentity>() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing identity extension\n",
        )
            .into_response();
    };
    let user_id = identity.user_id.clone();
    let requested_session = request
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let is_delete = request.method() == Method::DELETE;

    if let Some(session_id) = requested_session.as_deref()
        && !bindings.authorize(session_id, &user_id)
    {
        return StatusCode::NOT_FOUND.into_response();
    }

    let response = next.run(request).await;
    if let Some(session_id) = requested_session {
        if is_delete {
            bindings.remove(&session_id);
        }
    } else if let Some(session_id) = response
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
    {
        bindings.bind(session_id, &user_id);
    }
    response
}

/// A `LocalSessionManager` with [`SESSION_KEEP_ALIVE`] as its idle timeout.
fn inner_manager() -> LocalSessionManager {
    // Both `LocalSessionManager` and `SessionConfig` are `#[non_exhaustive]`,
    // so struct literals are forbidden outside the crate.  We use
    // `Default::default()` to get a value, then mutate the public fields.
    let mut mgr = LocalSessionManager::default();
    mgr.session_config.keep_alive = Some(SESSION_KEEP_ALIVE);
    // The default keeps every finished answer in memory for a minute.
    mgr.session_config.completed_cache_ttl = std::time::Duration::ZERO;
    mgr
}

/// Error returned by [`CappedSessionManager`].
#[derive(Debug)]
pub enum CappedSessionError {
    Inner(LocalSessionManagerError),
    CapReached,
}

impl std::fmt::Display for CappedSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(e) => write!(f, "inner session manager error: {e}"),
            Self::CapReached => write!(
                f,
                "session cap reached ({MAX_SESSIONS} sessions active); try again later"
            ),
        }
    }
}

impl std::error::Error for CappedSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inner(e) => Some(e),
            Self::CapReached => None,
        }
    }
}

impl From<LocalSessionManagerError> for CappedSessionError {
    fn from(e: LocalSessionManagerError) -> Self {
        Self::Inner(e)
    }
}

impl From<CappedSessionError> for std::io::Error {
    fn from(e: CappedSessionError) -> Self {
        Self::other(e.to_string())
    }
}

/// A [`LocalSessionManager`] that refuses new sessions once `limit` are live.
///
/// `create_gate` makes the check and the insert one step, so parallel
/// `initialize` requests cannot overshoot the limit.
pub struct CappedSessionManager {
    inner: LocalSessionManager,
    limit: usize,
    create_gate: tokio::sync::Mutex<()>,
}

impl CappedSessionManager {
    pub fn new() -> Self {
        Self::with_limit(MAX_SESSIONS)
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            inner: inner_manager(),
            limit,
            create_gate: tokio::sync::Mutex::new(()),
        }
    }

    async fn session_count(&self) -> usize {
        self.inner.sessions.read().await.len()
    }
}

impl SessionManager for CappedSessionManager {
    type Error = CappedSessionError;
    type Transport = SessionTransport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        let _create_guard = self.create_gate.lock().await;
        let count = self.session_count().await;
        if count >= self.limit {
            warn!(
                count,
                limit = self.limit,
                "session cap reached; rejecting new initialize"
            );
            return Err(CappedSessionError::CapReached);
        }
        Ok(self.inner.create_session().await?)
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        Ok(self.inner.initialize_session(id, message).await?)
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        Ok(self.inner.close_session(id).await?)
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        Ok(self.inner.has_session(id).await?)
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.create_stream(id, message).await?)
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        Ok(self.inner.accept_message(id, message).await?)
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.create_standalone_stream(id).await?)
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.resume(id, last_event_id).await?)
    }

    async fn restore_session(
        &self,
        id: SessionId,
    ) -> Result<RestoreOutcome<Self::Transport>, Self::Error> {
        Ok(self.inner.restore_session(id).await?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::Router;
    use axum::http::header::HeaderValue;
    use axum::middleware;
    use axum::routing::post;
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn session_is_available_only_to_its_verified_subject() {
        let bindings = SessionIdentityBindings::new();
        bindings.bind("session-1", "user-a");

        assert!(bindings.authorize("session-1", "user-a"));
        assert!(!bindings.authorize("session-1", "user-b"));
        assert!(!bindings.authorize("unknown", "user-a"));
    }

    #[test]
    fn removing_session_removes_identity_binding() {
        let bindings = SessionIdentityBindings::new();
        bindings.bind("session-1", "user-a");
        bindings.remove("session-1");
        assert!(!bindings.authorize("session-1", "user-a"));
    }

    #[tokio::test]
    async fn middleware_binds_initialize_response_and_rejects_other_subject() {
        let bindings = SessionIdentityBindings::new();
        let app = Router::new()
            .route(
                "/mcp",
                post(|| async {
                    let mut response = StatusCode::OK.into_response();
                    response
                        .headers_mut()
                        .insert("mcp-session-id", HeaderValue::from_static("session-1"));
                    response
                }),
            )
            .layer(middleware::from_fn_with_state(
                bindings,
                bind_session_identity,
            ));

        let mut initialize = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .body(Body::empty())
            .unwrap();
        initialize.extensions_mut().insert(AuthenticatedIdentity {
            user_id: "user-a".into(),
            email: None,
            name: None,
            exp: None,
        });
        assert_eq!(
            app.clone().oneshot(initialize).await.unwrap().status(),
            StatusCode::OK
        );

        let mut resumed = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("mcp-session-id", "session-1")
            .body(Body::empty())
            .unwrap();
        resumed.extensions_mut().insert(AuthenticatedIdentity {
            user_id: "user-a".into(),
            email: None,
            name: None,
            exp: None,
        });
        assert_eq!(
            app.clone().oneshot(resumed).await.unwrap().status(),
            StatusCode::OK
        );

        let mut stolen = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("mcp-session-id", "session-1")
            .body(Body::empty())
            .unwrap();
        stolen.extensions_mut().insert(AuthenticatedIdentity {
            user_id: "user-b".into(),
            email: None,
            name: None,
            exp: None,
        });
        assert_eq!(
            app.oneshot(stolen).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod cap_tests {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService,
    };

    use super::*;

    /// A server with no tools; the transport is what is under test.
    #[derive(Clone)]
    struct Bare;
    impl rmcp::ServerHandler for Bare {}

    fn transport(
        manager: Arc<CappedSessionManager>,
    ) -> StreamableHttpService<Bare, CappedSessionManager> {
        StreamableHttpService::new(|| Ok(Bare), manager, StreamableHttpServerConfig::default())
    }

    fn post(body: &serde_json::Value) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn initialize() -> serde_json::Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "1.0.0"}
            }
        })
    }

    /// Each refused request would otherwise hold a slot until the cap refuses
    /// every `initialize`.
    #[tokio::test]
    async fn session_less_non_initialize_posts_do_not_burn_slots() {
        let manager = Arc::new(CappedSessionManager::with_limit(2));
        let service = transport(Arc::clone(&manager));
        let tools_list = serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        for _ in 0..8 {
            let response = service.handle(post(&tools_list)).await;
            assert!(!response.status().is_success());
        }
        let response = service.handle(post(&initialize())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(manager.session_count().await, 1);
    }

    #[tokio::test]
    async fn the_cap_refuses_a_session_until_one_closes() {
        let manager = CappedSessionManager::with_limit(2);
        let (first, _first_worker) = manager.create_session().await.unwrap();
        let (_second, _second_worker) = manager.create_session().await.unwrap();
        assert!(matches!(
            manager.create_session().await,
            Err(CappedSessionError::CapReached)
        ));

        manager.close_session(&first).await.unwrap();
        assert!(manager.create_session().await.is_ok());
    }
}
