//! Serves the hermes/0 channel methods (docs/PROTOCOL.md) to one connected channel plugin.

use crate::agent::{Agent, OWNER, WORKSPACE};
use crate::peer::{Incoming, Peer, RpcError};
use crate::store::Event;
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc};

/// session id -> highest stored seq already sent to this channel
type Subs = Arc<Mutex<HashMap<String, i64>>>;

pub async fn serve(agent: Arc<Agent>, peer: Peer, mut incoming: mpsc::UnboundedReceiver<Incoming>) {
    let subs: Subs = Arc::default();
    let forwarder = {
        let (agent, peer, subs) = (agent.clone(), peer.clone(), subs.clone());
        let mut rx = agent.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(e) => forward(&peer, &subs, &e),
                    // Fell behind: stored events can be re-read; lost deltas are covered by message.completed.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let sessions: Vec<String> = subs.lock().unwrap().keys().cloned().collect();
                        for s in sessions {
                            let _ = replay(&agent, &peer, &subs, &s, None);
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    };
    while let Some(m) = incoming.recv().await {
        let result = handle(&agent, &peer, &subs, &m.method, &m.params);
        if let Some(id) = m.id {
            let _ = peer.respond(id, result);
        }
    }
    forwarder.abort();
}

fn forward(peer: &Peer, subs: &Subs, e: &Event) {
    let mut subs = subs.lock().unwrap();
    let Some(last) = subs.get_mut(&e.session_id) else {
        return;
    };
    if let Some(seq) = e.seq {
        if seq <= *last {
            return; // already sent by replay
        }
        *last = seq;
    }
    let _ = peer.notify("event", e.to_wire());
}

/// Sends stored events after `after` (or after the last one sent). Holds the lock throughout,
/// so live events can't overtake the replay.
fn replay(
    agent: &Agent,
    peer: &Peer,
    subs: &Subs,
    session: &str,
    after: Option<i64>,
) -> Result<()> {
    let mut subs = subs.lock().unwrap();
    let last = subs.entry(session.to_string()).or_insert(0);
    if let Some(a) = after {
        *last = a;
    }
    for e in agent.store().events_after(session, *last)? {
        *last = e.seq.unwrap_or(*last);
        peer.notify("event", e.to_wire())?;
    }
    Ok(())
}

fn str_param<'a>(params: &'a Value, name: &str) -> Result<&'a str, RpcError> {
    params[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::invalid_params(format!("missing string param {name:?}")))
}

fn handle(
    agent: &Arc<Agent>,
    peer: &Peer,
    subs: &Subs,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let store = agent.store();
    match method {
        "session.create" => {
            let ws = str_param(params, "workspaceId")?;
            if ws != WORKSPACE {
                return Err(RpcError::invalid_params(format!(
                    "unknown workspace {ws:?}; the only one is {WORKSPACE:?}"
                )));
            }
            let id = store.create_session(OWNER, ws).map_err(RpcError::failed)?;
            Ok(json!({"sessionId": id}))
        }
        "session.list" => {
            let sessions = store
                .list_sessions(OWNER, str_param(params, "workspaceId")?)
                .map_err(RpcError::failed)?;
            Ok(json!({"sessions": sessions}))
        }
        "turn.submit" => {
            let session = str_param(params, "sessionId")?;
            let text = params["input"]["text"]
                .as_str()
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| RpcError::invalid_params("input.text must be a non-empty string"))?;
            let turn = agent
                .submit(OWNER, session, text.to_string())
                .map_err(RpcError::failed)?;
            Ok(json!({"turnId": turn}))
        }
        "turn.interrupt" => {
            agent
                .interrupt(OWNER, str_param(params, "turnId")?)
                .map_err(RpcError::failed)?;
            Ok(json!({}))
        }
        "events.subscribe" => {
            let session = str_param(params, "sessionId")?;
            let after = match &params["afterSeq"] {
                Value::Null => 0,
                v => v.as_i64().filter(|n| *n >= 0).ok_or_else(|| {
                    RpcError::invalid_params("afterSeq must be a non-negative integer")
                })?,
            };
            store
                .check_session(OWNER, session)
                .map_err(RpcError::failed)?;
            // A seq past the end would otherwise hide live events until the log caught up.
            let after = after.min(store.last_seq(session).map_err(RpcError::failed)?);
            replay(agent, peer, subs, session, Some(after)).map_err(RpcError::failed)?;
            Ok(json!({}))
        }
        _ => Err(RpcError::not_found(method)),
    }
}
