//! A running plugin process: spawn, handshake (docs/PROTOCOL.md), shutdown.

use crate::manifest::{Kind, Plugin};
use crate::peer::{Incoming, Peer};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::{Value, json};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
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
    pub fn spawn(p: &Plugin) -> Result<(Self, mpsc::UnboundedReceiver<Incoming>)> {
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

    /// Runs the handshake for the plugin's kind.
    pub async fn initialize(&self, p: &Plugin) -> Result<()> {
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
            return self.peer.notify("notifications/initialized", json!({}));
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
        self.peer.notify("initialized", json!({}))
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
