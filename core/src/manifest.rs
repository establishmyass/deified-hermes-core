//! `plugin.toml` parsing and validation. See docs/PROTOCOL.md.

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tool,
    Channel,
    Hook,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Tool => "tool",
            Kind::Channel => "channel",
            Kind::Hook => "hook",
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    R,
    Rw,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsGrant {
    pub path: String,
    #[allow(dead_code, reason = "enforced by the sandbox in M2")]
    pub access: Access,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    #[serde(default)]
    pub fs: Vec<FsGrant>,
    #[serde(default)]
    pub network: Vec<String>,
    #[serde(default)]
    #[allow(dead_code, reason = "enforced by the sandbox in M2")]
    pub exec: bool,
    #[serde(default)]
    pub secrets: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub kind: Kind,
    pub command: Vec<String>,
    #[serde(default)]
    pub capabilities: Capabilities,
    #[serde(default)]
    pub config: toml::Table,
}

#[derive(Debug)]
pub struct Plugin {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

impl Manifest {
    pub fn parse(src: &str) -> Result<Self> {
        let m: Manifest = toml::from_str(src)?;
        m.validate()?;
        Ok(m)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            valid_id(&self.id),
            "invalid id {:?}: 2-64 chars, start with a-z, then a-z 0-9 . -",
            self.id
        );
        ensure!(!self.version.is_empty(), "version is empty");
        ensure!(
            self.command.first().is_some_and(|c| !c.is_empty()),
            "command is empty"
        );
        let caps = &self.capabilities;
        for g in &caps.fs {
            ensure!(
                g.path.starts_with('/')
                    || g.path == "$WORKSPACE"
                    || g.path.starts_with("$WORKSPACE/"),
                "fs path {:?} must be absolute or under $WORKSPACE",
                g.path
            );
            ensure!(
                !g.path.split('/').any(|p| p == ".."),
                "fs path {:?} contains '..'",
                g.path
            );
        }
        for n in &caps.network {
            valid_network(n)?;
        }
        for s in &caps.secrets {
            ensure!(
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
                "secret name {s:?} must be UPPER_SNAKE_CASE"
            );
        }
        Ok(())
    }
}

fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (2..=64).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

fn valid_network(n: &str) -> Result<()> {
    let bad = || {
        anyhow!("network grant {n:?} must be 'listen:<host>:<port>' or 'connect:<host>[:<port>]'")
    };
    let (verb, target) = n.split_once(':').ok_or_else(bad)?;
    match verb {
        "listen" => {
            let (host, port) = target.rsplit_once(':').ok_or_else(bad)?;
            ensure!(!host.is_empty() && port.parse::<u16>().is_ok(), bad());
        }
        "connect" => ensure!(!target.is_empty(), bad()),
        _ => bail!(bad()),
    }
    Ok(())
}

/// Loads every `<root>/*/plugin.toml`, sorted by id. Fails on any invalid manifest or duplicate id.
pub fn discover(root: &Path) -> Result<Vec<Plugin>> {
    let mut plugins = Vec::new();
    for entry in std::fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
        // Absolute, so commands stay valid after the child changes directory.
        let dir = std::fs::canonicalize(entry?.path())?;
        let file = dir.join("plugin.toml");
        if !file.is_file() {
            continue;
        }
        let src = std::fs::read_to_string(&file)?;
        let manifest =
            Manifest::parse(&src).with_context(|| format!("invalid {}", file.display()))?;
        plugins.push(Plugin { dir, manifest });
    }
    plugins.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
    if let Some(w) = plugins
        .windows(2)
        .find(|w| w[0].manifest.id == w[1].manifest.id)
    {
        bail!("duplicate plugin id {:?}", w[0].manifest.id);
    }
    Ok(plugins)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
id = "hermes.web"
version = "0.1.0"
kind = "channel"
command = ["./hermes-web"]
[capabilities]
fs = [{ path = "$WORKSPACE/src", access = "r" }]
network = ["listen:127.0.0.1:8787", "connect:api.anthropic.com:443"]
secrets = ["API_KEY_2"]
[config]
listen = "127.0.0.1:8787"
"#;

    fn with(from: &str, to: &str) -> Result<Manifest> {
        Manifest::parse(&OK.replace(from, to))
    }

    #[test]
    fn parses_valid_manifest() {
        let m = Manifest::parse(OK).unwrap();
        assert_eq!(m.kind, Kind::Channel);
        assert_eq!(m.capabilities.fs[0].access, Access::R);
        assert!(!m.capabilities.exec);
        assert_eq!(m.config["listen"].as_str(), Some("127.0.0.1:8787"));
    }

    #[test]
    fn rejects_invalid_manifests() {
        for (from, to) in [
            ("hermes.web", "Hermes.Web"),
            ("hermes.web", "h"),
            ("\"channel\"", "\"daemon\""),
            ("[\"./hermes-web\"]", "[]"),
            ("$WORKSPACE/src", "$WORKSPACE/../etc"),
            ("$WORKSPACE/src", "relative/path"),
            ("\"r\"", "\"x\""),
            ("listen:127.0.0.1:8787\",", "listen:127.0.0.1\","),
            ("connect:api.anthropic.com:443", "bind:0.0.0.0:1"),
            ("API_KEY_2", "api-key"),
            ("[config]", "surprise = 1\n[config]"),
        ] {
            assert!(with(from, to).is_err(), "accepted {from} -> {to}");
        }
    }
}
