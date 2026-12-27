//! Says at once which arguments a call lacks and where to get them. The
//! library's own message names only the first. Keeps errors short.

use rmcp::ErrorData;
use rmcp::model::{CallToolResponse, CallToolResult, ContentBlock, JsonObject, Tool};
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
