//! `hermes.toml`: where data lives, which model providers exist, and which models serve each capability.

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// The git repository the agent works in, made absolute; `$WORKSPACE` in plugin manifests.
    #[serde(default)]
    pub workspace: Option<PathBuf>,
    pub providers: Vec<Provider>,
    /// capability -> ordered "provider:model" targets; the first that answers wins.
    pub models: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub id: String,
    pub kind: ProviderKind,
    pub base_url: String,
    /// Name of the environment variable holding the API key; omit for keyless local servers.
    #[serde(default)]
    pub api_key_env: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    /// OpenAI-compatible `/chat/completions` (OpenAI, vLLM, llama.cpp, ingine, …).
    Openai,
}

fn default_data_dir() -> PathBuf {
    ".hermes".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let src = std::fs::read_to_string(path).with_context(|| {
            format!(
                "reading {} (start from hermes.example.toml)",
                path.display()
            )
        })?;
        Self::parse(&src).with_context(|| format!("invalid {}", path.display()))
    }

    pub fn parse(src: &str) -> Result<Self> {
        let mut c: Config = toml::from_str(src)?;
        if let Some(ws) = &mut c.workspace {
            *ws = std::fs::canonicalize(&*ws)
                .with_context(|| format!("workspace {}", ws.display()))?;
            ensure!(
                ws.join(".git").exists(),
                "workspace {} is not a git repository",
                ws.display()
            );
            let data =
                std::fs::canonicalize(&c.data_dir).or_else(|_| std::path::absolute(&c.data_dir))?;
            ensure!(
                !data.starts_with(&*ws),
                "data_dir {} is inside the workspace, where plugins could read and rewrite the history",
                data.display()
            );
        }
        let mut ids = std::collections::HashSet::new();
        for p in &c.providers {
            ensure!(
                ids.insert(p.id.as_str()),
                "duplicate provider id {:?}",
                p.id
            );
            ensure!(
                p.base_url.starts_with("http://") || p.base_url.starts_with("https://"),
                "provider {:?}: base_url must be http(s)",
                p.id
            );
        }
        ensure!(
            c.models.contains_key("default"),
            "[models] needs a `default` capability"
        );
        for (cap, targets) in &c.models {
            ensure!(!targets.is_empty(), "capability {cap:?} lists no models");
            for t in targets {
                match t.split_once(':') {
                    Some((p, m)) if ids.contains(p) && !m.is_empty() => {}
                    _ => bail!(
                        "capability {cap:?}: {t:?} must be \"<provider-id>:<model>\" with a known provider"
                    ),
                }
            }
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
[[providers]]
id = "local"
kind = "openai"
base_url = "http://127.0.0.1:8080/v1"

[models]
default = ["local:inkblot-2-mini"]
"#;

    #[test]
    fn parses_and_validates() {
        let c = Config::parse(OK).unwrap();
        assert_eq!(c.data_dir, PathBuf::from(".hermes"));
        assert_eq!(c.providers[0].kind, ProviderKind::Openai);
        for (from, to) in [
            ("default =", "fast ="),
            ("local:inkblot", "other:inkblot"),
            ("local:inkblot-2-mini", "local:"),
            ("http://127", "ftp://127"),
            ("\"openai\"", "\"bogus\""),
        ] {
            assert!(
                Config::parse(&OK.replace(from, to)).is_err(),
                "accepted {from} -> {to}"
            );
        }
    }

    #[test]
    fn workspace_must_be_a_git_repo() {
        let dir = std::env::temp_dir().join(format!("hermes-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let with = |p: &Path| Config::parse(&format!("workspace = {p:?}\n{OK}"));
        assert!(with(&dir).is_err());
        assert!(with(&dir.join("missing")).is_err());
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let ws = with(&dir.join(".git/..")).unwrap().workspace.unwrap();
        assert_eq!(ws, dir.canonicalize().unwrap());
        let inside = format!(
            "workspace = {dir:?}\ndata_dir = {:?}\n{OK}",
            dir.join("data")
        );
        assert!(Config::parse(&inside).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
