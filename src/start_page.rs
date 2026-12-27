//! The page at `/`, for people who open the server's address in a browser.
//!
//! It says what the server is and how to connect. It names no version and no
//! setting: anyone can open it.

use axum::extract::State;
use axum::http::header;
use axum::response::{Html, IntoResponse};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

const NAME: &str = "caldav-mcp";
const PURPOSE: &str = "Your calendars for Claude, ChatGPT and other AI clients. Your sign-in decides what they can see.";
/// Client and how to add the server there; `{}` stands for the address.
const CONNECT: &[(&str, &str)] = &[
    (
        "Claude (web, desktop, mobile)",
        "Settings, Connectors, Add custom connector, then paste the address.",
    ),
    (
        "ChatGPT",
        "Settings, Apps &amp; Connectors, Create, then paste the address.",
    ),
    (
        "Claude Code",
        "<code>claude mcp add --transport http caldav {}</code>",
    ),
    (
        "Others",
        "Any client that supports MCP over Streamable HTTP.",
    ),
];
const SOURCE: &str = env!("CARGO_PKG_REPOSITORY");
const STYLE: &str = concat!(
    include_str!("../ui/kit.css"),
    include_str!("../ui/start.css")
);
const SCRIPT: &str = include_str!("../ui/start.js");

/// The finished page and its content policy.
#[derive(Clone, Debug)]
pub struct StartPage {
    html: String,
    policy: String,
}

impl StartPage {
    /// `address` is what a client connects to, ending in `/mcp`.
    pub fn new(address: &str) -> Self {
        let address = escape(address);
        let mut connect = String::new();
        for (client, how) in CONNECT {
            let how = how.replace("{}", &address);
            connect.extend(["<div><dt>", client, "</dt><dd>", &how, "</dd></div>"]);
        }
        // The kit takes dark colours from an attribute that a view sets itself.
        let dark = "<script>if(matchMedia('(prefers-color-scheme: dark)').matches)document.documentElement.dataset.theme='dark'</script>";
        let theme_script = dark
            .trim_start_matches("<script>")
            .trim_end_matches("</script>");
        let html = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{NAME} for AI assistants</title>\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
             <style>{STYLE}</style>{dark}</head><body><main><h1>{NAME} for AI assistants</h1><p>{PURPOSE}</p>\
             <div class=\"addr\"><code>{address}</code><button type=\"button\" hidden>Copy</button></div>\
             <h2>How to connect</h2><dl>{connect}</dl><footer>Open source: <a href=\"{SOURCE}\">{SOURCE}</a></footer></main><script>{SCRIPT}</script></body></html>"
        );
        let policy = format!(
            "default-src 'none'; style-src '{}'; script-src '{}' '{}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            hash(STYLE),
            hash(theme_script),
            hash(SCRIPT)
        );
        Self { html, policy }
    }
}

fn hash(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    format!(
        "sha256-{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub async fn show(State(page): State<StartPage>) -> impl IntoResponse {
    (
        [
            (header::CONTENT_SECURITY_POLICY, page.policy),
            (header::CACHE_CONTROL, "public, max-age=300".to_owned()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::REFERRER_POLICY, "no-referrer".to_owned()),
        ],
        Html(page.html),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_shows_the_address_and_no_version() {
        let page = StartPage::new("https://mcp.example.org/mcp");
        assert!(page.html.contains("https://mcp.example.org/mcp"));
        assert!(!page.html.contains(env!("CARGO_PKG_VERSION")));
        assert!(!page.policy.contains("unsafe-inline"));
    }

    #[test]
    fn the_address_cannot_break_out_of_the_page() {
        let page = StartPage::new("https://x/\"><script>alert(1)</script>");
        assert!(!page.html.contains("<script>alert"));
    }
}
