//! Tools offered by MCP tool plugins, exposed to the model as OpenAI-style functions.

use crate::peer::Peer;
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

const CALL_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Tools {
    by_name: HashMap<String, (Peer, Value)>,
}

impl Tools {
    /// Lists the plugin's tools (following pagination) and adds them. Names must be unique across plugins.
    pub async fn register(&mut self, plugin_id: &str, peer: Peer) -> Result<usize> {
        let mut cursor: Option<Value> = None;
        let mut count = 0;
        loop {
            let params = cursor.map_or(json!({}), |c| json!({"cursor": c}));
            let page = peer.request("tools/list", params).await?;
            for t in page["tools"].as_array().into_iter().flatten() {
                let name = t["name"].as_str().unwrap_or_default();
                // OpenAI-compatible APIs reject other names.
                ensure!(
                    (1..=64).contains(&name.len())
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                    "{plugin_id}: tool name {name:?} must be 1-64 of a-z A-Z 0-9 _ -"
                );
                ensure!(
                    !self.by_name.contains_key(name),
                    "{plugin_id}: tool {name:?} is already provided by another plugin"
                );
                let schema = json!({"type": "function", "function": {
                    "name": name,
                    "description": t["description"].as_str().unwrap_or_default(),
                    "parameters": t.get("inputSchema").cloned().unwrap_or(json!({"type": "object"})),
                }});
                self.by_name
                    .insert(name.to_string(), (peer.clone(), schema));
                count += 1;
            }
            match page.get("nextCursor").filter(|c| !c.is_null()) {
                Some(c) => cursor = Some(c.clone()),
                None => return Ok(count),
            }
        }
    }

    pub fn schemas(&self) -> Vec<Value> {
        let mut s: Vec<_> = self
            .by_name
            .values()
            .map(|(_, schema)| schema.clone())
            .collect();
        s.sort_by(|a, b| {
            a["function"]["name"]
                .as_str()
                .cmp(&b["function"]["name"].as_str())
        });
        s
    }

    /// Calls a tool; failures come back as `(message, true)` for the model to see, never as Err.
    pub async fn call(&self, name: &str, arguments: &str) -> (String, bool) {
        let Some((peer, _)) = self.by_name.get(name) else {
            return (format!("unknown tool {name:?}"), true);
        };
        let raw = if arguments.trim().is_empty() {
            "{}"
        } else {
            arguments
        };
        let args = match serde_json::from_str::<Value>(raw) {
            Ok(v) if v.is_object() => v,
            _ => return ("arguments must be a JSON object".into(), true),
        };
        let call = peer.request("tools/call", json!({"name": name, "arguments": args}));
        match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Err(_) => (
                format!("tool {name:?} timed out after {}s", CALL_TIMEOUT.as_secs()),
                true,
            ),
            Ok(Err(e)) => (format!("{e:#}"), true),
            Ok(Ok(r)) => (
                flatten_content(&r["content"]),
                r["isError"].as_bool().unwrap_or(false),
            ),
        }
    }
}

fn flatten_content(content: &Value) -> String {
    let parts: Vec<String> = content
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| match c["text"].as_str() {
            Some(t) if c["type"] == "text" => t.to_string(),
            _ => format!(
                "[{} content omitted]",
                c["type"].as_str().unwrap_or("unknown")
            ),
        })
        .collect();
    parts.join("\n")
}
