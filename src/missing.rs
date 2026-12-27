//! Says at once which arguments a call lacks and where to get them. The
//! library's own message names only the first.

use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool};
use serde_json::Value;

/// The answer to a call that lacks arguments, or `None` when it has them all.
pub fn missing_arguments(
    tool: Option<&Tool>,
    arguments: Option<&JsonObject>,
) -> Option<CallToolResult> {
    let tool = tool?;
    let fields = tool.input_schema.get("properties")?;
    let lacking: Vec<String> = tool
        .input_schema
        .get("required")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|name| {
            // `null` is no value for a field of one plain type.
            let plain = fields[*name]["type"].is_string();
            arguments
                .and_then(|given| given.get(*name))
                .is_none_or(|value| value.is_null() && plain)
        })
        .map(|name| {
            let about = fields[name]["description"].as_str();
            let about = about.map(|text| format!(": {text}")).unwrap_or_default();
            format!("- `{name}`{about}")
        })
        .collect();
    (!lacking.is_empty()).then(|| {
        let text = format!("{} also needs:\n{}", tool.name, lacking.join("\n"));
        CallToolResult::error(vec![ContentBlock::text(text)])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answer(arguments: &Value) -> Option<String> {
        let schema = json!({
            "type": "object",
            "properties": {
                "href": {"type": "string", "description": "From `list_books`."},
                "name": {"type": "string"},
                "extra": {"type": "string"},
                "any": {"description": "May be null."},
            },
            "required": ["href", "name", "any"],
        });
        let schema = schema.as_object().cloned().unwrap_or_default();
        let tool = Tool::new("get_book", "", std::sync::Arc::new(schema));
        let answer = missing_arguments(Some(&tool), arguments.as_object())?;
        assert_eq!(answer.is_error, Some(true));
        let text = answer.content.first()?.as_text()?;
        Some(text.text.clone())
    }

    #[test]
    fn every_missing_argument_is_named_with_its_description() {
        assert_eq!(
            answer(&json!({"any": null})).as_deref(),
            Some("get_book also needs:\n- `href`: From `list_books`.\n- `name`")
        );
        assert_eq!(
            answer(&json!({"href": "a", "name": null, "any": 1})).as_deref(),
            Some("get_book also needs:\n- `name`")
        );
        assert!(answer(&json!(null)).is_some());
    }

    #[test]
    fn a_complete_call_goes_on() {
        assert_eq!(answer(&json!({"href": "a", "name": "", "any": null})), None);
        assert!(missing_arguments(None, None).is_none());
    }
}
