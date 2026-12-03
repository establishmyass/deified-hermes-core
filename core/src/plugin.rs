//! A running plugin process: spawn, handshake (docs/PROTOCOL.md), shutdown.

use crate::manifest::{Kind, Plugin};
use crate::peer::{Incoming, Peer};
use crate::sandbox;
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::sync::mpsc;

pub const HERMES_PROTOCOL: &str = "hermes/0";
pub const MCP_PROTOCOL: &str = "2025-06-18";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PluginProcess {
    pub id: String,
    pub peer: Peer,
    child: tokio::process::Child,
}

impl PluginProcess {
    /// Starts the plugin in its sandbox. Call from a long-lived thread: bubblewrap's
    /// --die-with-parent kills the plugin when the thread that spawned it exits.
    pub fn spawn(
        p: &Plugin,
        workspace: Option<&Path>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<Incoming>)> {
        let mut child = sandbox::command(p, workspace)?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .context("spawning bwrap")?;
        let (stdin, stdout) = (
            child.stdin.take().expect("piped"),
            child.stdout.take().expect("piped"),
        );
        let (peer, incoming) = Peer::new(stdout, stdin);
        Ok((
            Self {
                id: p.manifest.id.clone(),
                peer,
                child,
            },
            incoming,
        ))
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, self.peer.request(method, params))
            .await
            .map_err(|_| anyhow!("{method} timed out"))?
    }

    /// Runs the handshake for the plugin's kind. `origin` is where the owner signs in (hermes/0 only).
    /// Returns a hermes/0 plugin's initialize reply; Null for an MCP server.
    pub async fn initialize(&self, p: &Plugin, origin: &str) -> Result<Value> {
        if p.manifest.kind == Kind::Tool {
            let r = self
                .request(
                    "initialize",
                    json!({"protocolVersion": MCP_PROTOCOL, "capabilities": {},
                           "clientInfo": {"name": "hermesd", "version": env!("CARGO_PKG_VERSION")}}),
                )
                .await?;
            ensure!(
                r["protocolVersion"].is_string(),
                "MCP initialize: no protocolVersion"
            );
            self.peer.notify("notifications/initialized", json!({}))?;
            return Ok(Value::Null);
        }
        let r = self
            .request(
                "initialize",
                json!({"protocolVersion": HERMES_PROTOCOL, "pluginId": p.manifest.id, "config": p.manifest.config, "origin": origin}),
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
        self.peer.notify("initialized", json!({}))?;
        Ok(r)
    }

    /// Closes stdin and waits up to 5 s for exit, then kills.
    pub async fn shutdown(mut self) {
        self.peer.close();
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .is_err()
        {
            eprintln!("hermesd: {} did not exit, killing", self.id);
            let _ = self.child.kill().await;
        }
    }
}
