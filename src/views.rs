//! Interactive views for clients that support MCP Apps (spec 2026-01-26).
//!
//! A view is a static page. The client shows it next to a tool result and hands
//! it that result; the page has no network access and no credentials. Clients
//! without support ignore the metadata and show the result as before.

use rmcp::ErrorData;
use rmcp::model::{ExtensionCapabilities, MetaObject, Resource, ResourceContents, Tool};
use serde_json::{Map, Value, json};
use std::sync::Arc;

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

/// Takes out of a schema what no model needs: every chat pays for the tool
/// list. A default stays only if it says more than "nothing given".
fn slim(schema: &mut Map<String, Value>) {
    schema.retain(|key, value| match key.as_str() {
        "$schema" | "title" => !value.is_string(),
        "default" => {
            !matches!(value, Value::Null | Value::Bool(false))
                && !matches!(value.as_str(), Some(""))
                && !value.as_array().is_some_and(Vec::is_empty)
        }
        // Rust number types, unknown to JSON Schema.
        "format" => !value.as_str().is_some_and(|format| {
            format.starts_with("uint")
                || format.starts_with("int")
                || format == "double"
                || format == "float"
        }),
        _ => true,
    });
    for (key, value) in schema.iter_mut() {
        match (key.as_str(), value) {
            // The keys in here are names, not schema keywords.
            ("properties" | "$defs", Value::Object(named)) => {
                for value in named.values_mut() {
                    slim_value(value);
                }
            }
            ("default" | "enum" | "const" | "examples", _) => {}
            ("description", Value::String(text)) => {
                *text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            }
            (_, value) => slim_value(value),
        }
    }
}

fn slim_value(value: &mut Value) {
    match value {
        Value::Object(schema) => slim(schema),
        Value::Array(list) => list.iter_mut().for_each(slim_value),
        _ => {}
    }
}

/// Shortens the schema of `tool` and names the view that shows its result, if
/// there is one.
pub fn attach(tool: &mut Tool) {
    slim(Arc::make_mut(&mut tool.input_schema));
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
    fn a_schema_loses_only_what_says_nothing() {
        let mut schema = json!({
            "$schema": "x", "title": "T", "type": "object", "required": ["title"],
            "properties": {
                "title": { "type": "string", "description": "Two\nlines", "default": "" },
                "format": { "type": "integer", "format": "uint32", "minimum": 0, "default": 0 },
                "on": { "type": "boolean", "default": true, "title": "On" },
                "day": { "type": ["string", "null"], "format": "date", "default": null }
            }
        });
        slim_value(&mut schema);
        assert_eq!(
            schema,
            json!({
                "type": "object", "required": ["title"],
                "properties": {
                    "title": { "type": "string", "description": "Two lines" },
                    "format": { "type": "integer", "minimum": 0, "default": 0 },
                    "on": { "type": "boolean", "default": true },
                    "day": { "type": ["string", "null"], "format": "date" }
                }
            })
        );
    }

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
    fn every_view_belongs_to_tools_that_exist() {
        let tools = crate::mcp::CaldavMcpService::all_tools();
        for name in VIEWS.iter().flat_map(|view| view.tools) {
            assert!(tools.iter().any(|tool| tool.name == *name), "{name}");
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
