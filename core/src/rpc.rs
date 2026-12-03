//! Plugin process + line-delimited JSON-RPC over its stdio. See docs/PROTOCOL.md.

use crate::manifest::{Kind, Plugin};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{ChildStdin, ChildStdout, Command};

pub const HERMES_PROTOCOL: &str = "hermes/0";
pub const MCP_PROTOCOL: &str = "2025-06-18";
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct PluginProcess {
    pub id: String,
    child: tokio::process::Child,
    stdin: Option<ChildStdin>,
    stdout: Lines<BufReader<ChildStdout>>,
    next_id: u64,
}

impl PluginProcess {
    pub fn spawn(p: &Plugin) -> Result<Self> {
        let cmd = &p.manifest.command;
        let program = if cmd[0].contains('/') {
            p.dir.join(&cmd[0])
        } else {
            cmd[0].clone().into()
        };
        // shortcut: env scrubbing only, no sandbox yet; bubblewrap/landlock enforcement lands in M2
        let mut child = Command::new(&program)
            .args(&cmd[1..])
            .current_dir(&p.dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning {}", program.display()))?;
        Ok(Self {
            id: p.manifest.id.clone(),
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().expect("piped")).lines(),
            child,
            next_id: 1,
        })
    }

    async fn send(&mut self, msg: &Value) -> Result<()> {
        let stdin = self.stdin.as_mut().ok_or_else(|| anyhow!("stdin closed"))?;
        let mut line = serde_json::to_vec(msg)?;
        line.push(b'\n');
        stdin.write_all(&line).await?;
        stdin.flush().await?;
        Ok(())
    }

    pub async fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
    }

    /// shortcut: one request at a time, other messages dropped; becomes a concurrent peer in M1
    pub async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        let read = async {
            loop {
                let line = self
                    .stdout
                    .next_line()
                    .await?
                    .ok_or_else(|| anyhow!("plugin closed stdout"))?;
                let msg: Value = serde_json::from_str(&line)
                    .with_context(|| format!("bad JSON from plugin: {line}"))?;
                if msg.get("id") != Some(&json!(id)) {
                    continue;
                }
                if let Some(err) = msg.get("error") {
                    bail!("{method} failed: {err}");
                }
                return msg
                    .get("result")
                    .cloned()
                    .ok_or_else(|| anyhow!("{method}: reply has no result"));
            }
        };
        tokio::time::timeout(TIMEOUT, read)
            .await
            .map_err(|_| anyhow!("{method} timed out"))?
    }

    /// Runs the handshake for the plugin's kind and returns a one-line summary.
    pub async fn initialize(&mut self, p: &Plugin) -> Result<String> {
        if p.manifest.kind == Kind::Tool {
            let r = self
                .request(
                    "initialize",
                    json!({"protocolVersion": MCP_PROTOCOL, "capabilities": {},
                           "clientInfo": {"name": "hermesd", "version": env!("CARGO_PKG_VERSION")}}),
                )
                .await?;
            ensure!(
                r.get("protocolVersion").is_some_and(Value::is_string),
                "MCP initialize: no protocolVersion"
            );
            self.notify("notifications/initialized", json!({})).await?;
            let tools = self.request("tools/list", json!({})).await?;
            let n = tools["tools"].as_array().map_or(0, Vec::len);
            return Ok(format!(
                "mcp {} ({n} tools)",
                r["protocolVersion"].as_str().unwrap_or_default()
            ));
        }
        let r = self
            .request(
                "initialize",
                json!({"protocolVersion": HERMES_PROTOCOL, "pluginId": p.manifest.id, "config": p.manifest.config}),
            )
            .await?;
        ensure!(
            r["protocolVersion"] == HERMES_PROTOCOL,
            "plugin speaks {}, need {HERMES_PROTOCOL}",
            r["protocolVersion"]
        );
        ensure!(
            r["kind"] == p.manifest.kind.as_str(),
            "plugin says kind {}, manifest says {}",
            r["kind"],
            p.manifest.kind.as_str()
        );
        self.notify("initialized", json!({})).await?;
        Ok(HERMES_PROTOCOL.to_string())
    }

    /// Closes stdin and waits up to 5 s for exit, then kills.
    pub async fn shutdown(mut self) {
        self.stdin = None;
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .is_err()
        {
            eprintln!("hermesd: {} did not exit, killing", self.id);
            let _ = self.child.kill().await;
        }
    }
}
