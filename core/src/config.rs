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
        let c: Config = toml::from_str(src)?;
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
}
