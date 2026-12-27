//! Says at once which arguments a call lacks and which ones the tool does not
//! have. The library names only the first missing one and drops unknown ones
//! without a word. Keeps errors short.

use rmcp::ErrorData;
use rmcp::model::{CallToolResponse, CallToolResult, ContentBlock, JsonObject, Tool};
use serde_json::Value;

/// The answer to a call with missing or unknown arguments, or `None` when it
/// can go on. A tool without arguments ignores what it gets: some clients send
/// a placeholder.
pub fn wrong_arguments(
    tool: Option<&Tool>,
    arguments: Option<&JsonObject>,
) -> Option<CallToolResult> {
    let tool = tool?;
    let schema = &tool.input_schema;
    let fields = schema.get("properties")?.as_object()?;
    let required = schema.get("required").and_then(Value::as_array);
    let lacking: Vec<String> = required
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|name| fields.get(name).map(|field| (name, field)))
        .filter(|(name, field)| {
            // `null` is no value for a field of one plain type.
            let plain = field["type"].is_string();
            arguments
                .and_then(|given| given.get(*name))
                .is_none_or(|value| value.is_null() && plain)
        })
        .map(|(name, field)| {
            let about = field["description"].as_str();
            let about = about.map(|text| format!(": {text}")).unwrap_or_default();
            format!("- `{name}`{about}")
        })
        .collect();
    // With `additionalProperties` the tool itself decides about other names.
    let closed = !fields.is_empty() && !schema.contains_key("additionalProperties");
    let unknown: Vec<String> = arguments
        .into_iter()
        .flat_map(JsonObject::keys)
        .filter(|name| closed && !fields.contains_key(*name))
        .take(5)
        .map(|name| format!("`{}`", name.chars().take(60).collect::<String>()))
        .collect();
    let mut parts = Vec::new();
    if !lacking.is_empty() {
        parts.push(format!("{} also needs:\n{}", tool.name, lacking.join("\n")));
    }
    if !unknown.is_empty() {
        let names: Vec<_> = fields.keys().map(|name| format!("`{name}`")).collect();
        parts.push(format!(
            "{} did not run: it has no argument {}. Its arguments: {}.",
            tool.name,
            unknown.join(", "),
            names.join(", ")
        ));
    }
    (!parts.is_empty()).then(|| CallToolResult::error(vec![ContentBlock::text(parts.join("\n"))]))
}

/// More than any message needs, unless it repeats an oversized argument.
const LONGEST_ERROR: usize = 4000;

/// Cuts the middle out of an oversized error; the advice stands at its end.
pub fn short_errors(
    response: Result<CallToolResponse, ErrorData>,
) -> Result<CallToolResponse, ErrorData> {
    match response {
        Ok(CallToolResponse::Complete(mut result)) if result.is_error == Some(true) => {
            for block in &mut result.content {
                if let ContentBlock::Text(content) = block
                    && let Some(short) = shortened(&content.text)
                {
                    content.text = short;
                }
            }
            Ok(CallToolResponse::Complete(result))
        }
        Err(mut error) => {
            if let Some(short) = shortened(&error.message) {
                error.message = short.into();
            }
            Err(error)
        }
        other => other,
    }
}

fn shortened(text: &str) -> Option<String> {
    if text.len() <= LONGEST_ERROR {
        return None;
    }
    let start = text.floor_char_boundary(LONGEST_ERROR / 2);
    let end = text.ceil_char_boundary(text.len() - LONGEST_ERROR / 2);
    Some(format!("{} … {}", &text[..start], &text[end..]))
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
        let answer = wrong_arguments(Some(&tool), arguments.as_object())?;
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
        assert!(wrong_arguments(None, None).is_none());
    }

    #[test]
    fn an_unknown_argument_stops_the_call() {
        assert_eq!(
            answer(&json!({"href": "a", "name": "", "any": 1, "nmae": 1})).as_deref(),
            Some(
                "get_book did not run: it has no argument `nmae`. \
                 Its arguments: `any`, `extra`, `href`, `name`."
            )
        );
        let both = answer(&json!({"href": "a", "any": 1, "nmae": 1})).unwrap_or_default();
        assert!(both.contains("also needs:\n- `name`") && both.contains("no argument `nmae`"));
        let long = json!({"href": "a", "name": "", "any": 1, "x".repeat(100_000): 1});
        assert!(answer(&long).is_some_and(|text| text.len() < 300));
    }

    #[test]
    fn a_tool_without_arguments_or_with_open_ones_ignores_unknown_names() {
        for schema in [
            json!({"type": "object", "properties": {}}),
            json!({"properties": {"a": {}}, "additionalProperties": true}),
        ] {
            let schema = schema.as_object().cloned().unwrap_or_default();
            let tool = Tool::new("whoami", "", std::sync::Arc::new(schema));
            let given = json!({"random_string": "x"});
            assert!(wrong_arguments(Some(&tool), given.as_object()).is_none());
        }
    }

    #[test]
    fn an_error_does_not_repeat_an_oversized_argument() {
        let long = format!("`{}` is no id; call `list_books`", "ẞ".repeat(100_000));
        let answer = CallToolResult::error(vec![ContentBlock::text(long.clone())]);
        let answer = short_errors(Ok(answer.into()));
        let error = short_errors(Err(ErrorData::invalid_params(long, None)));
        let mut texts =
            vec![error.map_or_else(|error| error.message.to_string(), |_| String::new())];
        if let Ok(CallToolResponse::Complete(result)) = answer {
            texts.extend(
                result
                    .content
                    .iter()
                    .filter_map(|c| c.as_text())
                    .map(|c| c.text.clone()),
            );
        }
        assert_eq!(texts.len(), 2);
        for text in texts {
            assert!(text.len() < LONGEST_ERROR + 20, "{}", text.len());
            assert!(text.starts_with('`') && text.ends_with("call `list_books`"));
        }
    }

    #[test]
    fn other_answers_stay_whole() {
        let long = "a".repeat(LONGEST_ERROR + 1);
        let answer = CallToolResult::success(vec![ContentBlock::text(long.clone())]);
        let answer = short_errors(Ok(answer.into()));
        assert!(matches!(answer, Ok(CallToolResponse::Complete(result))
            if result.content.first().and_then(|c| c.as_text()).is_some_and(|c| c.text == long)));
    }
}
