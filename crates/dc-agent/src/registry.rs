use dc_llm::ToolSpec;
use serde_json::{Map, Value, json};

pub struct Param {
    pub name: &'static str,
    pub kind: &'static str,
    pub required: bool,
    pub help: &'static str,
}

pub struct Tool {
    pub name: &'static str,
    pub help: &'static str,
    pub params: &'static [Param],
}

const fn req(name: &'static str, kind: &'static str, help: &'static str) -> Param {
    Param { name, kind, required: true, help }
}

const fn opt(name: &'static str, kind: &'static str, help: &'static str) -> Param {
    Param { name, kind, required: false, help }
}

pub const TOOLS: &[Tool] = &[
    Tool { name: "http", help: "send one HTTP request; the observation gives an evidence id such as E3", params: &[req("url", "string", "path or URL on the target"), opt("method", "string", "GET, POST, ..."), opt("headers", "object", "header name to value"), opt("body", "string", "request body")] },
    Tool { name: "probe", help: "GET several paths at once; each result gets an evidence id", params: &[req("paths", "array", "paths such as /a")] },
    Tool { name: "crawl", help: "follow links, forms and API paths of the target", params: &[] },
    Tool { name: "test", help: "run the built-in verified checks on one endpoint", params: &[req("url", "string", "endpoint path"), opt("method", "string", "GET or POST"), opt("params", "array", "parameter names")] },
    Tool { name: "headers", help: "audit the security headers and cookies of the root page", params: &[] },
    Tool { name: "port", help: "TCP connect scan of the target host (in scope only)", params: &[opt("ports", "any", "a spec such as 3000,8080 or an array of numbers")] },
    Tool { name: "finding", help: "record a weakness the engine can check in the evidence", params: &[req("evidence", "string", "evidence id such as E3"), req("quote", "string", "exact text from that evidence"), req("counterevidence", "string", "strongest case against the finding"), opt("check", "string", "short id"), opt("title", "string", "what is wrong"), opt("severity", "string", "high, medium, low or info"), opt("confidence", "string", "high, medium or low")] },
    Tool { name: "candidate", help: "open or close a hypothesis", params: &[req("title", "string", "the hypothesis"), opt("state", "string", "open, confirmed, ruled_out or proof_gap"), opt("reason", "string", "why it is closed")] },
    Tool { name: "threat_model", help: "record the attacker, assets and trust boundaries", params: &[req("text", "string", "the threat model")] },
    Tool { name: "unknown", help: "record an open question", params: &[req("question", "string", "the question")] },
    Tool { name: "resolve", help: "answer an open question", params: &[req("id", "string", "question id such as Q1"), req("answer", "string", "the answer")] },
    Tool { name: "skill", help: "load a workflow file from the skills list", params: &[req("name", "string", "skill name")] },
    Tool { name: "web_search", help: "search the web for a technique or product; never name the target", params: &[req("query", "string", "the search text")] },
    Tool { name: "browser", help: "render a page with a headless browser so its JavaScript runs; the rendered DOM becomes evidence", params: &[req("url", "string", "path or URL on the target"), opt("marker", "string", "text to look for in the rendered DOM")] },
    Tool { name: "proxy_list", help: "list the most recent requests that shell commands sent through the proxy", params: &[opt("limit", "integer", "how many to list")] },
    Tool { name: "proxy_view", help: "show one recorded exchange; its response becomes evidence", params: &[req("id", "integer", "exchange number, such as 3 for P3")] },
    Tool { name: "proxy_replay", help: "send a recorded request again through the scope check and budget", params: &[req("id", "integer", "exchange number"), opt("body", "string", "replacement body")] },
    Tool { name: "parallel", help: "run up to 4 child agents at once, each on its own objective; they share the request budget", params: &[req("tasks", "array", "list of {\"objective\": \"...\", \"max_steps\": 6}")] },
    Tool { name: "finish", help: "stop when the objective is covered", params: &[opt("summary", "string", "what was found and why you stopped"), opt("accept_open", "boolean", "finish even with open questions or candidates")] },
    Tool { name: "read_file", help: "read a file in the workspace", params: &[req("path", "string", "path inside the workspace")] },
    Tool { name: "list_dir", help: "list a folder in the workspace", params: &[opt("path", "string", "folder inside the workspace")] },
    Tool { name: "write_file", help: "write a file in the workspace (needs operator approval)", params: &[req("path", "string", "path inside the workspace"), req("content", "string", "file content")] },
    Tool { name: "shell", help: "run a shell command in the workspace (needs operator approval unless allowlisted)", params: &[req("command", "string", "the command")] },
    Tool { name: "ask_user", help: "ask the operator a question and wait for the answer", params: &[req("question", "string", "the question")] },
];

fn kind_schema(kind: &str) -> Value {
    match kind {
        "any" => json!({}),
        other => json!({"type": other}),
    }
}

fn schema(tool: &Tool) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for p in tool.params {
        let mut entry = kind_schema(p.kind);
        if let Value::Object(map) = &mut entry {
            map.insert("description".into(), json!(p.help));
        }
        properties.insert(p.name.into(), entry);
        if p.required {
            required.push(p.name);
        }
    }
    json!({"type": "object", "properties": properties, "required": required, "additionalProperties": true})
}

pub fn specs() -> Vec<ToolSpec> {
    TOOLS.iter().map(|t| ToolSpec { name: t.name.into(), description: t.help.into(), schema: schema(t) }).collect()
}

fn kind_ok(kind: &str, value: &Value) -> bool {
    match kind {
        "any" => true,
        "string" => value.is_string(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        _ => true,
    }
}

pub fn check_args(name: &str, args: &Value) -> Result<(), String> {
    let Some(tool) = TOOLS.iter().find(|t| t.name == name) else {
        return Ok(());
    };
    for p in tool.params {
        match args.get(p.name) {
            None if p.required => return Err(format!("{name} needs \"{}\" ({})", p.name, p.help)),
            Some(v) if !kind_ok(p.kind, v) => return Err(format!("\"{}\" for {name} must be a {}", p.name, p.kind)),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_a_schema_with_its_required_fields() {
        let all = specs();
        assert_eq!(all.len(), TOOLS.len());
        let finding = all.iter().find(|s| s.name == "finding").unwrap();
        let required = finding.schema["required"].as_array().unwrap();
        assert!(required.iter().any(|r| r == "counterevidence"));
    }

    #[test]
    fn missing_or_mistyped_arguments_are_named() {
        assert!(check_args("http", &json!({})).unwrap_err().contains("\"url\""));
        assert!(check_args("probe", &json!({"paths": "/a"})).unwrap_err().contains("must be a array"));
        assert!(check_args("http", &json!({"url": "/x"})).is_ok());
        assert!(check_args("no_such_tool", &json!({})).is_ok());
    }
}
