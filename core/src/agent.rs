//! The agent loop: one turn per session at a time, interruptible, everything recorded in the event log.

use crate::model::{Delta, Router, Usage};
use crate::store::{Event, Store, new_id, now_ms};
use crate::tools::Tools;
use anyhow::{Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use tokio::task::AbortHandle;

/// V1 has a single user. Identity arrives in M3.
pub const OWNER: &str = "owner";
// shortcut: one workspace per hermesd (hermes.toml `workspace`), add ids to the config when V2 needs more
pub const WORKSPACE: &str = "default";
const MAX_ROUNDS: usize = 25;
const SYSTEM_PROMPT: &str =
    "You are Deified Hermes, a coding agent. Use the available tools when they help. Be concise.";

pub struct Agent {
    store: Store,
    router: Router,
    tools: Tools,
    events: broadcast::Sender<Event>,
    /// session id -> the turn running in it
    running: Mutex<HashMap<String, (String, AbortHandle)>>,
}

impl Agent {
    pub fn new(store: Store, router: Router, tools: Tools) -> Arc<Self> {
        Arc::new(Self {
            store,
            router,
            tools,
            events: broadcast::channel(1024).0,
            running: Mutex::default(),
        })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Every event, stored or transient, as it happens.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    fn record(&self, session: &str, turn: &str, kind: &str, data: Value) -> Result<()> {
        let e = self.store.append(session, turn, kind, data)?;
        let _ = self.events.send(e);
        Ok(())
    }

    /// Records an event only while `turn` is still the session's running turn. Checked under the
    /// same lock `interrupt` takes, so nothing lands in the log after `turn.interrupted`.
    fn record_live(&self, session: &str, turn: &str, kind: &str, data: Value) -> Result<()> {
        let running = self.running.lock().unwrap();
        ensure!(
            running.get(session).is_some_and(|(t, _)| t == turn),
            "turn {turn} is no longer running"
        );
        self.record(session, turn, kind, data)
    }

    fn is_live(&self, session: &str, turn: &str) -> bool {
        let running = self.running.lock().unwrap();
        running.get(session).is_some_and(|(t, _)| t == turn)
    }

    fn transient(&self, session: &str, turn: &str, kind: &str, data: Value) {
        let _ = self.events.send(Event {
            seq: None,
            session_id: session.into(),
            turn_id: turn.into(),
            kind: kind.into(),
            data,
            at: now_ms(),
        });
    }

    /// Starts a turn and returns its id; the work continues in the background.
    pub fn submit(
        self: &Arc<Self>,
        user_id: &str,
        session_id: &str,
        text: String,
    ) -> Result<String> {
        self.store.check_session(user_id, session_id)?;
        let mut running = self.running.lock().unwrap();
        ensure!(
            !running.contains_key(session_id),
            "a turn is already running in this session"
        );
        let turn_id = new_id();
        self.record(
            session_id,
            &turn_id,
            "turn.started",
            json!({"input": {"text": text}}),
        )?;
        let (this, s, t) = (self.clone(), session_id.to_string(), turn_id.clone());
        let task = tokio::spawn(async move {
            let outcome = this.run_turn(&s, &t).await;
            this.finish(&s, &t, outcome);
        });
        running.insert(session_id.into(), (turn_id.clone(), task.abort_handle()));
        Ok(turn_id)
    }

    pub fn interrupt(&self, user_id: &str, turn_id: &str) -> Result<()> {
        let mut running = self.running.lock().unwrap();
        let session = running
            .iter()
            .find(|(_, (t, _))| t == turn_id)
            .map(|(s, _)| s.clone())
            .ok_or_else(|| anyhow!("turn is not running"))?;
        self.store.check_session(user_id, &session)?;
        let (_, abort) = running.remove(&session).expect("found above");
        abort.abort();
        self.record(&session, turn_id, "turn.interrupted", json!({}))
    }

    fn finish(&self, session: &str, turn: &str, outcome: Result<Usage>) {
        let mut running = self.running.lock().unwrap();
        if running.get(session).is_none_or(|(t, _)| t != turn) {
            return; // interrupted; already recorded
        }
        running.remove(session);
        let recorded = match outcome {
            Ok(u) => self.record(
                session,
                turn,
                "turn.completed",
                json!({"usage": {"input": u.input, "output": u.output}}),
            ),
            Err(e) => self.record(
                session,
                turn,
                "turn.failed",
                json!({"error": format!("{e:#}")}),
            ),
        };
        if let Err(e) = recorded {
            eprintln!("hermesd: could not record end of turn {turn}: {e:#}");
        }
    }

    async fn run_turn(&self, session: &str, turn: &str) -> Result<Usage> {
        let schemas = self.tools.schemas();
        let mut total = Usage::default();
        for _ in 0..MAX_ROUNDS {
            let messages = history(&self.store.events_after(session, 0)?);
            let mut on_delta = |d: Delta| match d {
                Delta::Text(t) => {
                    self.transient(session, turn, "message.delta", json!({"text": t}))
                }
                Delta::Reasoning(r) => {
                    self.transient(session, turn, "reasoning.delta", json!({"text": r}))
                }
            };
            let c = self
                .router
                .complete("default", &messages, &schemas, &mut on_delta)
                .await?;
            total.input += c.usage.input;
            total.output += c.usage.output;
            let calls: Vec<Value> = c
                .tool_calls
                .iter()
                .map(|tc| json!({"id": tc.id, "name": tc.name, "arguments": tc.arguments}))
                .collect();
            self.record_live(
                session,
                turn,
                "message.completed",
                json!({"text": c.text, "reasoning": c.reasoning, "toolCalls": calls, "model": c.model,
                       "usage": {"input": c.usage.input, "output": c.usage.output}}),
            )?;
            if c.tool_calls.is_empty() {
                return Ok(total);
            }
            for call in &c.tool_calls {
                // No tool may start once the turn is interrupted.
                ensure!(
                    self.is_live(session, turn),
                    "turn {turn} is no longer running"
                );
                let (content, is_error) = self.tools.call(&call.name, &call.arguments).await;
                self.record_live(
                    session,
                    turn,
                    "tool.result",
                    json!({"callId": call.id, "name": call.name, "content": content, "isError": is_error}),
                )?;
            }
        }
        bail!("stopped after {MAX_ROUNDS} model rounds")
    }
}

/// Rebuilds the chat transcript from the log. Tool calls left without a result (an interrupted
/// turn) get a placeholder, since providers reject a transcript with unanswered calls.
pub fn history(events: &[Event]) -> Vec<Value> {
    fn close(msgs: &mut Vec<Value>, open: &mut Vec<String>) {
        for id in open.drain(..) {
            msgs.push(json!({"role": "tool", "tool_call_id": id, "content": "(no result: the turn was interrupted)"}));
        }
    }
    let mut msgs = vec![json!({"role": "system", "content": SYSTEM_PROMPT})];
    let mut open: Vec<String> = Vec::new();
    for e in events {
        match e.kind.as_str() {
            "turn.started" => {
                close(&mut msgs, &mut open);
                // The previous request never got an answer (interrupted, failed, or hermesd died).
                // Without this the model would read it as still pending and answer it now.
                if msgs.last().is_some_and(|m| m["role"] == "user") {
                    msgs.push(json!({"role": "assistant", "content": "(no answer: that turn was interrupted or failed)"}));
                }
                msgs.push(json!({"role": "user", "content": e.data["input"]["text"]}));
            }
            "message.completed" => {
                close(&mut msgs, &mut open);
                let calls: Vec<Value> = e.data["toolCalls"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| {
                        let args = c["arguments"].as_str().unwrap_or_default();
                        // Providers may reject invalid JSON they produced themselves; the error already went back as the tool result.
                        let args = if serde_json::from_str::<Value>(args).is_ok_and(|v| v.is_object()) { args } else { "{}" };
                        json!({"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": args}})
                    })
                    .collect();
                let mut m = json!({"role": "assistant", "content": e.data["text"]});
                if !calls.is_empty() {
                    open = calls
                        .iter()
                        .filter_map(|c| c["id"].as_str().map(String::from))
                        .collect();
                    m["tool_calls"] = json!(calls);
                }
                msgs.push(m);
            }
            "tool.result" => {
                let id = e.data["callId"].as_str().unwrap_or_default();
                if let Some(i) = open.iter().position(|o| o == id) {
                    open.remove(i);
                    msgs.push(
                        json!({"role": "tool", "tool_call_id": id, "content": e.data["content"]}),
                    );
                }
            }
            _ => {}
        }
    }
    close(&mut msgs, &mut open);
    msgs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str, data: Value) -> Event {
        Event {
            seq: Some(1),
            session_id: "s".into(),
            turn_id: "t".into(),
            kind: kind.into(),
            data,
            at: 0,
        }
    }

    #[test]
    fn history_answers_interrupted_tool_calls() {
        let calls = json!([{"id": "a", "name": "x", "arguments": "{}"}, {"id": "b", "name": "x", "arguments": "{bad"}]);
        let events = [
            ev("turn.started", json!({"input": {"text": "one"}})),
            ev("message.completed", json!({"text": "", "toolCalls": calls})),
            ev("tool.result", json!({"callId": "a", "content": "done"})),
            ev("turn.interrupted", json!({})),
            ev("turn.started", json!({"input": {"text": "two"}})),
        ];
        let roles: Vec<_> = history(&events)
            .iter()
            .map(|m| {
                format!(
                    "{}:{}",
                    m["role"].as_str().unwrap(),
                    m["tool_call_id"].as_str().unwrap_or("")
                )
            })
            .collect();
        assert_eq!(
            roles,
            [
                "system:",
                "user:",
                "assistant:",
                "tool:a",
                "tool:b",
                "user:"
            ]
        );
        let h = history(&events);
        assert_eq!(h[2]["tool_calls"][1]["function"]["arguments"], "{}");
        assert!(h[4]["content"].as_str().unwrap().contains("interrupted"));
    }

    #[test]
    fn history_answers_an_interrupted_request() {
        let events = [
            ev("turn.started", json!({"input": {"text": "write a story"}})),
            ev("turn.interrupted", json!({})),
            ev("turn.started", json!({"input": {"text": "what is 2+2?"}})),
        ];
        let h = history(&events);
        let roles: Vec<_> = h.iter().map(|m| m["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["system", "user", "assistant", "user"]);
        assert!(h[2]["content"].as_str().unwrap().contains("interrupted"));
    }
}
