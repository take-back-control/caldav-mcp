//! Keeps answers short: the model reads them, and they stay in the chat.

use serde_json::Value;

/// Fields that mean something when empty: no keywords is an unread message.
const TELLING: &[&str] = &["value", "keywords", "body_text"];

/// Somebody else's documents, handed on as they are.
const FOREIGN: &[&str] = &["raw", "event", "content"];

/// Leaves empty fields out of the entries of every list. In a list of a
/// hundred they say nothing a hundred times. The answer's own fields stay, so
/// "there is no next page" is still said.
pub fn without_empty_fields(mut answer: Value) -> Value {
    lists_in(&mut answer);
    answer
}

fn lists_in(value: &mut Value) {
    match value {
        Value::Object(fields) => fields
            .iter_mut()
            .filter(|(name, _)| !FOREIGN.contains(&name.as_str()))
            .for_each(|(_, value)| lists_in(value)),
        Value::Array(entries) => entries.iter_mut().for_each(clear),
        _ => {}
    }
}

fn clear(entry: &mut Value) {
    match entry {
        Value::Object(fields) => fields.retain(|name, value| {
            if FOREIGN.contains(&name.as_str()) {
                return true;
            }
            clear(value);
            TELLING.contains(&name.as_str()) || !is_empty(value)
        }),
        Value::Array(entries) => entries.iter_mut().for_each(clear),
        _ => {}
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(entries) => entries.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_entries_of_lists_lose_their_empty_fields() {
        let answer = json!({
            "next": null,
            "found": [],
            "one": { "note": "" },
            "items": [{
                "note": "", "count": 0, "read": false, "tags": [], "names": ["", null],
                "from": { "name": null }, "value": "", "keywords": [],
                "sets": [{ "reps": 8, "rpe": null }],
                "raw": { "x": null }
            }]
        });
        assert_eq!(
            without_empty_fields(answer),
            json!({
                "next": null,
                "found": [],
                "one": { "note": "" },
                "items": [{
                    "count": 0, "read": false, "names": ["", null], "value": "", "keywords": [],
                    "sets": [{ "reps": 8 }], "raw": { "x": null }
                }]
            })
        );
    }
}
