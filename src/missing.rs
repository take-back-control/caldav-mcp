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
    let mut lacking = Vec::new();
    lacking_fields(schema, schema, arguments, "", &mut lacking);
    // With `additionalProperties` the tool itself decides about other names. Where it is false,
    // a wrong name may be why another one is missing: `body` for `body_text`.
    let closed = schema.get("additionalProperties").map_or_else(
        || !fields.is_empty(),
        |others| others == &Value::Bool(false) && !lacking.is_empty(),
    );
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
        // A strict tool may know second spellings that it does not list.
        let has_no = if schema.contains_key("additionalProperties") {
            "it does not list"
        } else {
            "it has no"
        };
        parts.push(format!(
            "{} did not run: {has_no} argument {}. Its arguments: {}.",
            tool.name,
            unknown.join(", "),
            names.join(", ")
        ));
    }
    (!parts.is_empty()).then(|| CallToolResult::error(vec![ContentBlock::text(parts.join("\n"))]))
}

/// More than one answer needs.
const MOST_LACKING: usize = 30;

/// Collects the required fields that `given` lacks, also in the objects and
/// lists in it. `path` is where `given` stands in the arguments.
fn lacking_fields(
    root: &JsonObject,
    schema: &JsonObject,
    given: Option<&JsonObject>,
    path: &str,
    lacking: &mut Vec<String>,
) {
    let fields = schema.get("properties").and_then(Value::as_object);
    let required = schema.get("required").and_then(Value::as_array);
    for (name, field) in fields.into_iter().flatten() {
        let place = if path.is_empty() {
            name.clone()
        } else {
            format!("{path}.{name}")
        };
        // `null` is no value for a field of one plain type.
        let plain = resolved(root, field)["type"].is_string();
        let value = given
            .and_then(|given| given.get(name))
            .filter(|value| !(value.is_null() && plain));
        if value.is_none() {
            let is_required = required.is_some_and(|all| all.iter().any(|one| one == name));
            if !is_required || lacking.len() >= MOST_LACKING {
                continue;
            }
            let about = field["description"].as_str();
            let about = about.map(|text| format!(": {text}")).unwrap_or_default();
            lacking.push(format!("- `{place}`{about}"));
        }
        lacking_inside(root, field, value, &place, lacking);
    }
}

fn lacking_inside(
    root: &JsonObject,
    schema: &Value,
    given: Option<&Value>,
    path: &str,
    lacking: &mut Vec<String>,
) {
    let schema = resolved(root, schema);
    match given {
        Some(Value::Array(list)) => {
            for (at, item) in list.iter().enumerate() {
                let path = format!("{path}[{at}]");
                lacking_inside(root, &schema["items"], Some(item), &path, lacking);
            }
        }
        None | Some(Value::Object(_)) => {
            if let Some(schema) = schema.as_object() {
                let given = given.and_then(Value::as_object);
                lacking_fields(root, schema, given, path, lacking);
            }
        }
        Some(_) => {}
    }
}

/// The definition that a `$ref` names, or the schema itself.
fn resolved<'a>(root: &'a JsonObject, schema: &'a Value) -> &'a Value {
    schema["$ref"]
        .as_str()
        .and_then(|name| name.strip_prefix("#/$defs/"))
        .and_then(|name| root.get("$defs")?.get(name))
        .unwrap_or(schema)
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
                if let ContentBlock::Text(content) = block {
                    if let Some(plain) = in_plain_words(&content.text) {
                        content.text = plain;
                    }
                    if let Some(short) = shortened(&content.text) {
                        content.text = short;
                    }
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

/// The library's error about a field inside an argument, without its jargon
/// and without second spellings such as `forwardTo` beside `forward_to`.
fn in_plain_words(text: &str) -> Option<String> {
    const LIST: &str = "expected one of ";
    let reason = text.strip_prefix("failed to deserialize parameters: ")?;
    let names_at = reason.find(LIST).map_or(reason.len(), |at| at + LIST.len());
    let (start, names) = reason.split_at(names_at);
    let names: Vec<&str> = names.split(", ").collect();
    let second_spelling = |name: &str| {
        let mut snake = String::new();
        for letter in name.chars() {
            if letter.is_ascii_uppercase() {
                snake.push('_');
            }
            snake.push(letter.to_ascii_lowercase());
        }
        snake != name && names.contains(&snake.as_str())
    };
    let kept: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| !second_spelling(name))
        .collect();
    Some(format!("The tool did not run: {start}{}", kept.join(", ")))
}

fn shortened(text: &str) -> Option<String> {
    if text.len() <= LONGEST_ERROR {
        return None;
    }
    // An error may be JSON that a program reads: only its texts are cut.
    if text.starts_with('{')
        && let Ok(mut parsed) = serde_json::from_str(text)
    {
        return shorten_texts(&mut parsed).then(|| parsed.to_string());
    }
    let start = text.floor_char_boundary(LONGEST_ERROR / 2);
    let end = text.ceil_char_boundary(text.len() - LONGEST_ERROR / 2);
    Some(format!("{} … {}", &text[..start], &text[end..]))
}

/// Cuts every long text in this JSON and says whether there was one.
fn shorten_texts(value: &mut Value) -> bool {
    match value {
        Value::String(text) => shortened(text).is_some_and(|short| {
            *text = short;
            true
        }),
        Value::Array(items) => {
            items
                .iter_mut()
                .map(shorten_texts)
                .filter(|cut| *cut)
                .count()
                > 0
        }
        Value::Object(fields) => {
            fields
                .values_mut()
                .map(shorten_texts)
                .filter(|cut| *cut)
                .count()
                > 0
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_long_error_in_json_stays_json() {
        let many = json!({"diagnostics": vec!["unknown variable"; 1000]}).to_string();
        assert_eq!(shortened(&many), None);
        let long =
            json!({"code": "x", "list": ["y".repeat(100_000), "z".repeat(100_000)]}).to_string();
        let short = shortened(&long).unwrap_or_default();
        let read: Value = serde_json::from_str(&short).unwrap_or_default();
        assert_eq!(read["code"], "x");
        assert!(short.len() < 10_000 && short.contains(" … "));
    }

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
    fn missing_fields_in_objects_and_lists_are_named_too() {
        let schema = json!({
            "$defs": {
                "Workout": {"type": "object", "required": ["title", "sets"], "properties": {
                    "title": {"type": "string", "description": "Shown first."},
                    "sets": {"type": "array", "items": {"$ref": "#/$defs/Set"}},
                    "next": {"$ref": "#/$defs/Workout"},
                }},
                "Set": {"type": "object", "required": ["reps"], "properties": {
                    "reps": {"type": "integer"},
                }},
            },
            "properties": {"workout": {"$ref": "#/$defs/Workout"}},
            "required": ["workout"],
        });
        let schema = schema.as_object().cloned().unwrap_or_default();
        let tool = Tool::new("log", "", std::sync::Arc::new(schema));
        for (given, names) in [
            (
                json!({}),
                "- `workout`\n- `workout.sets`\n- `workout.title`: Shown first.",
            ),
            (
                json!({"workout": {"sets": [{"reps": 1}, {}, 7]}}),
                "- `workout.sets[1].reps`\n- `workout.title`: Shown first.",
            ),
            (
                json!({"workout": {"title": "a", "sets": [], "next": {"title": null, "sets": []}}}),
                "- `workout.next.title`: Shown first.",
            ),
        ] {
            let answer = wrong_arguments(Some(&tool), given.as_object());
            let text = answer.and_then(|answer| Some(answer.content[0].as_text()?.text.clone()));
            assert_eq!(text, Some(format!("log also needs:\n{names}")), "{given}");
        }
        for given in [
            json!({"workout": {"title": "a", "sets": []}}),
            json!({"workout": "a text"}),
        ] {
            assert!(wrong_arguments(Some(&tool), given.as_object()).is_none());
        }
        let many = json!({"workout": {"title": "a", "sets": vec![json!({}); 1000]}});
        let answer = wrong_arguments(Some(&tool), many.as_object());
        let text = answer.and_then(|answer| Some(answer.content[0].as_text()?.text.clone()));
        assert_eq!(
            text.map(|text| text.lines().count()),
            Some(MOST_LACKING + 1)
        );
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
    fn a_strict_tool_names_the_wrong_argument_beside_the_missing_one() {
        let schema = json!({"properties": {"body_text": {}, "to": {}}, "required": ["body_text"],
            "additionalProperties": false});
        let schema = schema.as_object().cloned().unwrap_or_default();
        let tool = Tool::new("send", "", std::sync::Arc::new(schema));
        let given = json!({"body": "Hi"});
        let answer = wrong_arguments(Some(&tool), given.as_object());
        let text = answer.and_then(|answer| Some(answer.content[0].as_text()?.text.clone()));
        assert!(
            text.is_some_and(|text| text.contains("`body_text`\nsend did not run")
                && text.contains("not list argument `body`. Its arguments: `body_text`, `to`."))
        );
        let other_spelling = json!({"body_text": "Hi", "sendTo": "a"});
        assert!(wrong_arguments(Some(&tool), other_spelling.as_object()).is_none());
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
    fn an_error_of_the_library_is_put_in_plain_words() {
        let plain = |reason: &str| {
            in_plain_words(&format!("failed to deserialize parameters: {reason}"))
                .unwrap_or_default()
        };
        assert_eq!(
            plain("unknown field `asRead`, expected one of `as_read`, `sendTo`, `send_to`, `URL`"),
            "The tool did not run: unknown field `asRead`, \
             expected one of `as_read`, `send_to`, `URL`"
        );
        assert_eq!(
            plain("invalid type: string \"5\", expected u32"),
            "The tool did not run: invalid type: string \"5\", expected u32"
        );
        assert_eq!(in_plain_words("the folder is gone"), None);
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
