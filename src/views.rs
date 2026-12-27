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

struct View {
    uri: &'static str,
    title: &'static str,
    description: &'static str,
    html: &'static str,
    /// The tools whose results it shows.
    tools: &'static [&'static str],
}

/// Puts a view together from its files in `ui/` and the shared kit.
macro_rules! page {
    ($name:literal) => {
        concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>",
            $name,
            "</title><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>",
            include_str!("../ui/kit.css"),
            include_str!(concat!("../ui/", $name, ".css")),
            "</style></head><body><main id=\"app\"></main><script>",
            include_str!("../ui/kit.js"),
            include_str!(concat!("../ui/", $name, ".js")),
            "</script></body></html>",
        )
    };
}

const VIEWS: &[View] = &[View {
    uri: "ui://caldav-mcp/calendar",
    title: "Calendar",
    description: "Events as a list or a calendar",
    html: page!("calendar"),
    tools: &["list_events", "search_events", "free_busy"],
}];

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
    if let Some(view) = VIEWS
        .iter()
        .find(|view| view.tools.contains(&tool.name.as_ref()))
    {
        tool.meta = Some(meta(json!({ "resourceUri": view.uri })));
    }
}

pub fn list() -> Vec<Resource> {
    VIEWS
        .iter()
        .map(|view| {
            Resource::new(view.uri, view.title)
                .with_description(view.description)
                .with_mime_type(MIME_TYPE)
        })
        .collect()
}

pub fn read(uri: &str) -> Result<ResourceContents, ErrorData> {
    let view = VIEWS
        .iter()
        .find(|view| view.uri == uri)
        .ok_or_else(|| ErrorData::resource_not_found("no such resource", None))?;
    Ok(ResourceContents::TextResourceContents {
        uri: view.uri.to_owned(),
        mime_type: Some(MIME_TYPE.to_owned()),
        text: view.html.to_owned(),
        // No domains: the client blocks every request the page could make.
        meta: Some(meta(json!({ "csp": {}, "prefersBorder": true }))),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The content comes from strangers. It may only reach the page as text.
    #[test]
    fn no_view_can_insert_markup_or_load_anything() {
        for View { uri, html, .. } in VIEWS {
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
                assert!(!html.contains(banned), "{uri}: {banned}");
            }
            assert_eq!(html.matches("<script").count(), 1, "{uri}");
            assert_eq!(html.matches("</script").count(), 1, "{uri}");
        }
    }

    #[test]
    fn every_view_belongs_to_tools_that_exist_and_only_read() {
        let tools = crate::mcp::CaldavMcpService::all_tools();
        for view in VIEWS {
            for name in view.tools {
                let tool = tools.iter().find(|tool| tool.name == *name).unwrap();
                let hints = tool.annotations.as_ref().unwrap();
                assert_eq!(hints.read_only_hint, Some(true), "{name}");
            }
        }
    }

    #[test]
    fn only_the_listed_views_can_be_read() {
        assert!(list().iter().all(|view| read(&view.uri).is_ok()));
        for uri in ["", "ui://", "ui://x/../y", "file:///etc/passwd"] {
            assert!(read(uri).is_err(), "{uri}");
        }
    }
}
