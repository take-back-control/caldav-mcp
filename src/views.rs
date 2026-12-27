//! Interactive views for clients that support MCP Apps (spec 2026-01-26).
//!
//! A view is a static page. The client shows it next to a tool result and hands
//! it that result; the page has no network access and no credentials. Clients
//! without support ignore the metadata and show the result as before.

use rmcp::ErrorData;
use rmcp::model::{ExtensionCapabilities, MetaObject, Resource, ResourceContents, Tool};
use serde_json::{Value, json};

const EXTENSION: &str = "io.modelcontextprotocol/ui";
const MIME_TYPE: &str = "text/html;profile=mcp-app";
const CALENDAR_URI: &str = "ui://caldav-mcp/calendar.html";
const CALENDAR_TOOLS: [&str; 3] = ["list_events", "search_events", "free_busy"];

const CALENDAR_HTML: &str = concat!(
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Calendar</title>",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>",
    include_str!("../ui/kit.css"),
    include_str!("../ui/calendar.css"),
    "</style></head><body><main id=\"app\"></main><script>",
    include_str!("../ui/kit.js"),
    include_str!("../ui/calendar.js"),
    "</script></body></html>",
);

fn meta(ui: Value) -> MetaObject {
    let mut meta = MetaObject::default();
    meta.0.insert("ui".to_owned(), ui);
    meta
}

pub fn extensions() -> ExtensionCapabilities {
    let mut extensions = ExtensionCapabilities::new();
    let mut settings = serde_json::Map::new();
    settings.insert("mimeTypes".to_owned(), json!([MIME_TYPE]));
    extensions.insert(EXTENSION.to_owned(), settings);
    extensions
}

/// Names the view that shows the result of `tool`, if there is one.
pub fn attach(tool: &mut Tool) {
    if CALENDAR_TOOLS.contains(&tool.name.as_ref()) {
        tool.meta = Some(meta(json!({ "resourceUri": CALENDAR_URI })));
    }
}

pub fn list() -> Vec<Resource> {
    vec![
        Resource::new(CALENDAR_URI, "Calendar")
            .with_description("Shows events as a list or a calendar")
            .with_mime_type(MIME_TYPE),
    ]
}

pub fn read(uri: &str) -> Result<ResourceContents, ErrorData> {
    if uri != CALENDAR_URI {
        return Err(ErrorData::resource_not_found("no such resource", None));
    }
    Ok(ResourceContents::TextResourceContents {
        uri: CALENDAR_URI.to_owned(),
        mime_type: Some(MIME_TYPE.to_owned()),
        text: CALENDAR_HTML.to_owned(),
        // No domains: the client blocks every request the page could make.
        meta: Some(meta(json!({ "csp": {}, "prefersBorder": true }))),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Event text comes from strangers who send invitations. It may only reach
    /// the page as text.
    #[test]
    fn the_view_cannot_insert_markup_or_load_anything() {
        for banned in [
            "innerHTML =",
            "innerHTML=",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "fetch(",
            "XMLHttpRequest",
            "src=",
            "@import",
            "url(",
        ] {
            assert!(!CALENDAR_HTML.contains(banned), "{banned}");
        }
        assert_eq!(CALENDAR_HTML.matches("<script").count(), 1);
        assert_eq!(CALENDAR_HTML.matches("</script").count(), 1);
    }

    #[test]
    fn only_the_listed_view_can_be_read() {
        assert_eq!(list().len(), 1);
        assert!(read(&list()[0].uri).is_ok());
        for uri in [
            "",
            "ui://caldav-mcp/",
            "ui://caldav-mcp/../x",
            "file:///etc/passwd",
        ] {
            assert!(read(uri).is_err(), "{uri}");
        }
    }
}
