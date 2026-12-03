//! Code-development tools as an MCP server over stdio. M0: handshake only, no tools yet.

use serde_json::{Value, json};
use std::io::{BufRead, Write};

const PROTOCOL: &str = "2025-06-18";

fn main() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&msg),
            Err(_) => Some(error(Value::Null, -32700, "parse error")),
        };
        if let Some(reply) = reply
            && writeln!(out, "{reply}").and_then(|_| out.flush()).is_err()
        {
            break;
        }
    }
}

/// Returns the reply to a request, or None for a notification.
fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hermes-code-tools", "version": env!("CARGO_PKG_VERSION")},
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": []}),
        _ => return Some(error(id, -32601, "method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_errors() {
        let init =
            handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
                .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL);
        assert!(
            handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none()
        );
        assert_eq!(
            handle(&json!({"id": 2, "method": "tools/list"})).unwrap()["result"]["tools"],
            json!([])
        );
        assert_eq!(
            handle(&json!({"id": 3, "method": "nope"})).unwrap()["error"]["code"],
            -32601
        );
    }
}
