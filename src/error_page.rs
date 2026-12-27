//! Errors for people: a browser that opens a sign-in address or a file link
//! gets a page instead of JSON. Apps get the same answer as before.

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use serde_json::Value;

use crate::start_page::{STYLE, THEME, escape, hash};

/// Longer answers are not one of this server's error texts.
const MAX_TEXT: usize = 8 * 1024;

pub async fn readable(request: Request, next: Next) -> Response {
    let person = request.method() == Method::GET
        && request
            .headers()
            .get(header::ACCEPT)
            .and_then(|accept| accept.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"));
    let response = next.run(request).await;
    let status = response.status();
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/html"));
    if !person || html || !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let text = to_bytes(body, MAX_TEXT).await.unwrap_or_default();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::CONTENT_TYPE);
    let page = page(&reason(&String::from_utf8_lossy(&text)));
    let policy = format!(
        "default-src 'none'; style-src '{}'; script-src '{}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        hash(STYLE),
        hash(THEME)
    );
    let headers = [
        (header::CONTENT_SECURITY_POLICY, policy.as_str()),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ];
    let mut answer = (status, parts.headers, headers, Html(page)).into_response();
    *answer.extensions_mut() = parts.extensions;
    answer.map(Body::new)
}

/// The text in one of this server's error answers, for a person.
fn reason(body: &str) -> String {
    let json: Value = serde_json::from_str(body).unwrap_or_default();
    let text = ["/error_description", "/error/message", "/message", "/error"]
        .iter()
        .find_map(|path| json.pointer(path)?.as_str())
        .unwrap_or_else(|| if json.is_null() { body.trim() } else { "" });
    if text.contains("expired state") {
        "This sign-in took too long or was already used. Start it again in your app.".to_owned()
    } else if text.contains("redirect_uri") {
        "The app that sent you here is not allowed to use this server.".to_owned()
    } else if text.is_empty() {
        "The server gave no reason.".to_owned()
    } else {
        let mut letters = text.chars();
        letters.next().map_or_else(String::new, |first| {
            first.to_uppercase().chain(letters).collect()
        })
    }
}

fn page(reason: &str) -> String {
    let reason = escape(reason);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>This did not work</title>\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
         <style>{STYLE}</style><script>{THEME}</script></head><body><main><h1>This did not work</h1><p role=\"alert\">{reason}</p>\
         <p class=\"muted\">If it keeps happening, send this text to the person who runs this server.</p></main></body></html>"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tower::ServiceExt as _;

    async fn answer(accept: &str, body: &'static str) -> (StatusCode, String, String) {
        let app = Router::new()
            .route(
                "/",
                get(move || async move { (StatusCode::BAD_REQUEST, body) }),
            )
            .layer(axum::middleware::from_fn(readable));
        let request = Request::get("/")
            .header(header::ACCEPT, accept)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let kind = response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .to_owned();
        let status = response.status();
        let text = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, kind, String::from_utf8(text.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_browser_gets_a_page_and_an_app_the_plain_answer() {
        let body = r#"{"error":"invalid_request","error_description":"<b>no</b> code"}"#;
        let (status, kind, page) = answer("text/html,*/*", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(kind.starts_with("text/html"));
        assert!(page.contains("&lt;b&gt;no&lt;/b&gt; code"));
        let (_, kind, plain) = answer("application/json", body).await;
        assert!(kind.starts_with("text/plain"));
        assert_eq!(plain, body);
    }

    #[tokio::test]
    async fn a_late_sign_in_says_what_to_do() {
        let (.., page) = answer("text/html", "unknown or expired state\n").await;
        assert!(page.contains("Start it again in your app."));
    }
}
