//! Says in plain words why the service behind this server did not do its part.

use std::error::Error as _;

const SERVER: &str = "the calendar server";

/// What a status code means, and what to do next.
pub fn status(code: u16) -> String {
    match code {
        413 => format!("this is too large for {SERVER} (HTTP 413)"),
        429 => format!("{SERVER} gets too many requests (HTTP 429); try again in a minute"),
        507 => format!("{SERVER} has no space left for this account (HTTP 507)"),
        502..=504 => {
            format!("{SERVER} is not available right now (HTTP {code}); try again in a few minutes")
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
        let cause = cause.map(|cause| format!(" ({cause})")).unwrap_or_default();
        format!("{SERVER} cannot be reached{cause}; try again in a few minutes")
    } else if error.is_timeout() {
        format!("{SERVER} did not answer in time")
    } else {
        format!("the connection to {SERVER} broke off")
    }
}

/// Whether the answer is a web page: a login or maintenance page of a proxy.
pub fn is_web_page(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .is_some_and(|value| {
            value
                .as_bytes()
                .to_ascii_lowercase()
                .starts_with(b"text/html")
        })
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
    async fn a_failed_connection_names_the_cause_but_not_the_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let get = || {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_millis(50))
                .build()
                .unwrap()
                .get(format!("http://{address}/user@example.org"))
                .send()
        };
        let slow = transport(&get().await.unwrap_err());
        assert!(slow.contains("in time"), "{slow}");
        drop(listener);
        let refused = transport(&get().await.unwrap_err());
        assert!(refused.contains("cannot be reached ("), "{refused}");
        assert!(!format!("{slow}{refused}").contains("example.org"));
    }
}
