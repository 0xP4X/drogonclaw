use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq)]
pub struct Action {
    pub thought: String,
    pub tool: String,
    pub args: Value,
}

pub fn parse(reply: &str) -> Result<Action, String> {
    let object = dc_llm::extract_json_object(reply).map_err(|e| e.to_string())?;
    let value: Value = serde_json::from_str(object).map_err(|e| format!("invalid JSON: {e}"))?;
    let tool = value
        .get("tool")
        .or_else(|| value.get("action"))
        .or_else(|| value.get("name"))
        .and_then(Value::as_str)
        .ok_or("the object has no \"tool\" field")?
        .trim()
        .to_string();
    let args = value.get("args").or_else(|| value.get("input")).cloned().unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return Err("\"args\" must be an object".into());
    }
    let thought = value.get("thought").and_then(Value::as_str).unwrap_or("").to_string();
    Ok(Action { thought, tool, args })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_clean_action() {
        let a = parse(r#"{"thought":"check search","tool":"http","args":{"url":"/x"}}"#).unwrap();
        assert_eq!(a.tool, "http");
        assert_eq!(a.args["url"], "/x");
        assert_eq!(a.thought, "check search");
    }

    #[test]
    fn tolerates_common_small_model_variations() {
        let a = parse("Here you go: {\"action\": \"finish\", \"input\": {\"summary\": \"done\"}}").unwrap();
        assert_eq!(a.tool, "finish");
        assert_eq!(a.args["summary"], "done");
        assert!(parse(r#"{"thought":"no tool here"}"#).is_err());
        assert!(parse(r#"{"tool":"http","args":"not-an-object"}"#).is_err());
        assert!(parse("just prose").is_err());
    }
}
