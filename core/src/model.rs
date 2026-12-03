//! Model router: capability -> ordered models, with failover, over provider adapters.
//! V1 ships one adapter: OpenAI-compatible streaming chat completions.

use crate::config::{Config, Provider, ProviderKind};
use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// Raw JSON text as the model produced it; may be invalid.
    pub arguments: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
}

#[derive(Debug, Default)]
pub struct Completion {
    pub text: String,
    pub reasoning: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
    pub model: String,
}

pub enum Delta<'a> {
    Text(&'a str),
    Reasoning(&'a str),
}

pub type OnDelta<'a> = dyn FnMut(Delta) + Send + 'a;

pub struct Router {
    client: reqwest::Client,
    providers: HashMap<String, Provider>,
    routes: HashMap<String, Vec<(String, String)>>,
}

impl Router {
    pub fn new(cfg: &Config) -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(300))
            .build()?;
        let routes = cfg
            .models
            .iter()
            .map(|(cap, targets)| {
                let t = targets
                    .iter()
                    .filter_map(|t| t.split_once(':'))
                    .map(|(p, m)| (p.into(), m.into()));
                (cap.clone(), t.collect())
            })
            .collect();
        let providers = cfg
            .providers
            .iter()
            .map(|p| (p.id.clone(), p.clone()))
            .collect();
        Ok(Self {
            client,
            providers,
            routes,
        })
    }

    /// Streams one completion. Falls over to the next model only if nothing was streamed yet,
    /// so the caller never sees output from two models mixed together.
    pub async fn complete(
        &self,
        capability: &str,
        messages: &[Value],
        tools: &[Value],
        on_delta: &mut OnDelta<'_>,
    ) -> Result<Completion> {
        let targets = self
            .routes
            .get(capability)
            .or_else(|| self.routes.get("default"))
            .ok_or_else(|| anyhow!("no models configured"))?;
        let mut last_err = anyhow!("no models for capability {capability:?}");
        for (provider_id, model) in targets {
            let provider = &self.providers[provider_id];
            let mut started = false;
            let mut tracked = |d: Delta| {
                started = true;
                on_delta(d)
            };
            let result = match provider.kind {
                ProviderKind::Openai => {
                    self.openai(provider, model, messages, tools, &mut tracked)
                        .await
                }
            };
            match result {
                Ok(c) => return Ok(c),
                Err(e) if started => return Err(e),
                Err(e) => {
                    eprintln!("hermesd: {provider_id}:{model} failed, trying next: {e:#}");
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    async fn openai(
        &self,
        provider: &Provider,
        model: &str,
        messages: &[Value],
        tools: &[Value],
        on_delta: &mut OnDelta<'_>,
    ) -> Result<Completion> {
        let mut body = json!({"model": model, "messages": messages, "stream": true,
                              "stream_options": {"include_usage": true}});
        if !tools.is_empty() {
            body["tools"] = json!(tools);
        }
        let url = format!(
            "{}/chat/completions",
            provider.base_url.trim_end_matches('/')
        );
        let mut req = self.client.post(&url).json(&body);
        if let Some(var) = &provider.api_key_env {
            let key = std::env::var(var)
                .with_context(|| format!("provider {:?}: ${var} is not set", provider.id))?;
            req = req.bearer_auth(key);
        }
        let resp = req.send().await.with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!(
                "{url}: {status}: {}",
                text.chars().take(500).collect::<String>()
            );
        }

        let mut acc = Accumulator::default();
        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk?);
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let Some(data) = std::str::from_utf8(&line)?.trim().strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data == "[DONE]" {
                    return Ok(acc.finish(model));
                }
                acc.apply(
                    &serde_json::from_str(data).with_context(|| format!("bad SSE data: {data}"))?,
                    on_delta,
                )?;
            }
        }
        // Some servers end the stream without [DONE]; a finish_reason means the answer is whole.
        if acc.finished {
            return Ok(acc.finish(model));
        }
        bail!("{url}: stream ended before the model finished")
    }
}

/// Folds OpenAI-style stream chunks into one Completion.
#[derive(Default)]
struct Accumulator {
    c: Completion,
    finished: bool,
}

impl Accumulator {
    fn apply(&mut self, chunk: &Value, on_delta: &mut OnDelta<'_>) -> Result<()> {
        if let Some(err) = chunk.get("error") {
            bail!("provider error: {err}");
        }
        if let Some(u) = chunk.get("usage").filter(|u| u.is_object()) {
            self.c.usage = Usage {
                input: u["prompt_tokens"].as_u64().unwrap_or(0),
                output: u["completion_tokens"].as_u64().unwrap_or(0),
            };
        }
        let Some(choice) = chunk["choices"].get(0) else {
            return Ok(());
        };
        if choice["finish_reason"].is_string() {
            self.finished = true;
        }
        let delta = &choice["delta"];
        if let Some(t) = delta["content"].as_str().filter(|t| !t.is_empty()) {
            self.c.text.push_str(t);
            on_delta(Delta::Text(t));
        }
        let reasoning = delta["reasoning_content"]
            .as_str()
            .or_else(|| delta["reasoning"].as_str());
        if let Some(r) = reasoning.filter(|r| !r.is_empty()) {
            self.c.reasoning.push_str(r);
            on_delta(Delta::Reasoning(r));
        }
        for tc in delta["tool_calls"].as_array().into_iter().flatten() {
            let i = tc["index"].as_u64().unwrap_or(0) as usize;
            if i > 128 {
                bail!("tool call index {i} out of range");
            }
            if self.c.tool_calls.len() <= i {
                self.c.tool_calls.resize_with(i + 1, || ToolCall {
                    id: String::new(),
                    name: String::new(),
                    arguments: String::new(),
                });
            }
            let call = &mut self.c.tool_calls[i];
            if let Some(id) = tc["id"].as_str() {
                call.id = id.into();
            }
            if let Some(n) = tc["function"]["name"].as_str() {
                call.name.push_str(n);
            }
            if let Some(a) = tc["function"]["arguments"].as_str() {
                call.arguments.push_str(a);
            }
        }
        Ok(())
    }

    fn finish(mut self, model: &str) -> Completion {
        for (i, call) in self.c.tool_calls.iter_mut().enumerate() {
            if call.id.is_empty() {
                call.id = format!("call_{i}");
            }
        }
        self.c.model = model.into();
        self.c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_inkblot_stream() {
        // Chunk shapes as served by ingine/inkblot-2-mini.
        let chunks = [
            json!({"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{"reasoning_content":"Need add"},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{"content":"Let me add."},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_8b","type":"function","function":{"name":"add","arguments":"{\"a"}}]},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\":2,\"b\":"}}]},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"3}"}}]},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}),
            json!({"choices":[],"usage":{"prompt_tokens":124,"completion_tokens":71,"total_tokens":195}}),
        ];
        let mut acc = Accumulator::default();
        let mut seen = String::new();
        for c in &chunks {
            acc.apply(c, &mut |d| match d {
                Delta::Text(t) => seen.push_str(t),
                Delta::Reasoning(r) => seen.push_str(&format!("[{r}]")),
            })
            .unwrap();
        }
        assert!(acc.finished);
        let c = acc.finish("inkblot-2-mini");
        assert_eq!(seen, "[Need add]Let me add.");
        assert_eq!(
            c.tool_calls,
            vec![ToolCall {
                id: "call_8b".into(),
                name: "add".into(),
                arguments: r#"{"a":2,"b":3}"#.into()
            }]
        );
        assert_eq!(
            c.usage,
            Usage {
                input: 124,
                output: 71
            }
        );
        assert!(
            Accumulator::default()
                .apply(&json!({"error": {"message": "boom"}}), &mut |_| {})
                .is_err()
        );
    }
}
