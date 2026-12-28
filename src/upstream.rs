//! Says in plain words why the service behind this server did not do its part.

use std::error::Error as _;

const SERVER: &str = "the calendar server";

/// What to do after a read that failed. Taken out where a change may have
/// been made all the same.
pub const AGAIN: &str = "; try again in a few minutes";

/// What a status code means, and what to do next.
pub fn status(code: u16) -> String {
    match code {
        413 => format!("this is too large for {SERVER} (HTTP 413)"),
        429 => format!("{SERVER} gets too many requests (HTTP 429); try again in a minute"),
        507 => format!("{SERVER} has no space left for this account (HTTP 507)"),
        502..=504 => {
            format!("{SERVER} is not available right now (HTTP {code}){AGAIN}")
        }
        500..=599 => {
            format!("{SERVER} had an internal error (HTTP {code}); if it stays, its logs say more")
        }
        _ => format!("{SERVER} answered with HTTP {code}"),
    }
}

/// Why there was no usable answer. Leaves the address out: it can hold names.
pub fn transport(error: &reqwest::Error) -> String {
    if error.is_connect() {
        let mut cause = error.source();
        while let Some(inner) = cause.and_then(std::error::Error::source) {
            cause = Some(inner);
        }
        let cause = match cause.map(ToString::to_string) {
            // The text of a certificate error lists host names.
            Some(text) if text.contains("certificate") => " (its certificate is not valid)".into(),
            Some(text) => format!(" ({text})"),
            None => String::new(),
        };
        format!("{SERVER} cannot be reached{cause}{AGAIN}")
    } else if error.is_timeout() {
        format!("{SERVER} did not answer in time{AGAIN}")
    } else {
        format!("the connection to {SERVER} broke off{AGAIN}")
    }
}

/// Sends `request`. Stalwart answers only a few requests or uploads per person at a time
/// and refuses the others before it does anything, so those are repeated for a
/// few seconds. Whatever is still refused then reads as "too many requests".
pub async fn send(request: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    let mut wait = std::time::Duration::from_millis(100);
    let mut request = request;
    loop {
        let again = request.try_clone();
        let response = request.send().await?;
        let is_short = response.content_length().is_some_and(|len| len < 4096);
        if response.status() != reqwest::StatusCode::BAD_REQUEST || !is_short {
            return Ok(response);
        }
        let headers = response.headers().clone();
        let body = response.bytes().await?;
        let mut answer = axum::http::Response::new(body);
        *answer.status_mut() = reqwest::StatusCode::BAD_REQUEST;
        *answer.headers_mut() = headers;
        if !String::from_utf8_lossy(answer.body()).contains("maxConcurrent") {
            return Ok(answer.into());
        }
        *answer.status_mut() = reqwest::StatusCode::TOO_MANY_REQUESTS;
        let Some(next) = again.filter(|_| wait.as_secs() < 5) else {
            return Ok(answer.into());
        };
        tokio::time::sleep(wait).await;
        wait *= 2;
        request = next;
    }
}

/// Whether the answer is a web page: a login or maintenance page of a proxy.
/// An empty answer is none, whatever its label.
pub fn is_web_page(headers: &reqwest::header::HeaderMap) -> bool {
    let is = |name, test: fn(&[u8]) -> bool| {
        headers
            .get(name)
            .is_some_and(|value| test(value.as_bytes()))
    };
    is(reqwest::header::CONTENT_TYPE, |kind| {
        kind.to_ascii_lowercase().starts_with(b"text/html")
    }) && !is(reqwest::header::CONTENT_LENGTH, |length| length == b"0")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_status_names_the_reason() {
        for (code, word) in [
            (413, "too large"),
            (429, "in a minute"),
            (500, "logs"),
            (503, "not available"),
            (507, "no space"),
            (418, "418"),
        ] {
            assert!(status(code).contains(word), "{}", status(code));
        }
    }

    #[tokio::test]
    async fn a_request_refused_for_too_many_at_once_is_repeated() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let server = MockServer::start().await;
        let limit =
            r#"{"type":"urn:ietf:params:jmap:error:limit","limit":"maxConcurrentRequests"}"#;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(400).set_body_string(limit))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_string("bad"))
            .expect(1)
            .mount(&server)
            .await;
        let http = reqwest::Client::new();
        let put = send(http.put(server.uri()).body("x")).await.unwrap();
        assert_eq!(put.status(), 201);
        // Any other refusal is passed on as it is, body included.
        let post = send(http.post(server.uri())).await.unwrap();
        assert_eq!(post.status(), 400);
        assert_eq!(post.text().await.unwrap(), "bad");
    }

    #[test]
    fn an_empty_answer_is_no_web_page() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("content-type", "text/HTML; charset=utf-8".parse().unwrap());
        assert!(is_web_page(&headers));
        headers.insert("content-length", "0".parse().unwrap());
        assert!(!is_web_page(&headers));
    }

    #[tokio::test]
    async fn a_failed_connection_names_the_cause_but_not_the_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let get = |address: std::net::SocketAddr| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_millis(50))
                .build()
                .unwrap()
                .get(format!("http://{address}/user@example.org"))
                .send()
        };
        let slow = transport(&get(address).await.unwrap_err());
        assert!(slow.contains("in time"), "{slow}");
        // Nobody listens there; the port of `listener` could go to another test.
        let refused = transport(&get(([127, 0, 0, 1], 1).into()).await.unwrap_err());
        assert!(refused.contains("cannot be reached ("), "{refused}");
        assert!(!format!("{slow}{refused}").contains("example.org"));
    }
}
