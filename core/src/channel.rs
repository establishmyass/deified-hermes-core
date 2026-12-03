//! Serves the hermes/0 channel methods (docs/PROTOCOL.md) to one connected channel plugin.

use crate::agent::{Agent, WORKSPACE};
use crate::identity::{Denied, Identity, Login};
use crate::peer::{Incoming, Peer, RpcError};
use crate::store::{Event, Store};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc};

/// session id -> highest stored seq already sent to this channel
type Subs = Arc<Mutex<HashMap<String, i64>>>;

pub async fn serve(
    agent: Arc<Agent>,
    identity: Arc<Identity>,
    peer: Peer,
    mut incoming: mpsc::UnboundedReceiver<Incoming>,
) {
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
        let result = handle(&agent, &identity, &peer, &subs, &m.method, &m.params);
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

/// Identity checks fail as "unauthenticated"; anything else is a plain failure.
fn fail(e: anyhow::Error) -> RpcError {
    if e.is::<Denied>() {
        RpcError::unauthenticated(e)
    } else {
        RpcError::failed(e)
    }
}

fn credential<T: serde::de::DeserializeOwned>(params: &Value) -> Result<T, RpcError> {
    T::deserialize(&params["credential"])
        .map_err(|e| RpcError::invalid_params(format!("credential: {e}")))
}

/// The only methods that work without a login token.
fn handle_identity(
    identity: &Identity,
    store: &Store,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let token = params["token"].as_str().unwrap_or_default();
    let login = |l: Login| json!({"token": l.token, "expiresAt": l.expires_at});
    match method {
        "identity.status" => Ok(json!({
            "registered": identity.registered(),
            "authenticated": identity.user(store, token).is_ok(),
        })),
        "identity.register.begin" => {
            let (id, options) = identity
                .register_begin(str_param(params, "setupCode")?)
                .map_err(fail)?;
            Ok(json!({"ceremonyId": id, "options": options}))
        }
        "identity.register.finish" => identity
            .register_finish(
                store,
                str_param(params, "ceremonyId")?,
                &credential(params)?,
            )
            .map(login)
            .map_err(fail),
        "identity.login.begin" => {
            let (id, options) = identity.login_begin(store).map_err(fail)?;
            Ok(json!({"ceremonyId": id, "options": options}))
        }
        "identity.login.finish" => identity
            .login_finish(
                store,
                str_param(params, "ceremonyId")?,
                &credential(params)?,
            )
            .map(login)
            .map_err(fail),
        "identity.logout" => identity
            .logout(store, token)
            .map(|()| json!({}))
            .map_err(fail),
        _ => Err(RpcError::not_found(method)),
    }
}

fn handle(
    agent: &Arc<Agent>,
    identity: &Identity,
    peer: &Peer,
    subs: &Subs,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let store = agent.store();
    if method.starts_with("identity.") {
        return handle_identity(identity, store, method, params);
    }
    let user = &identity
        .user(store, params["token"].as_str().unwrap_or_default())
        .map_err(fail)?;
    match method {
        "session.create" => {
            let ws = str_param(params, "workspaceId")?;
            if ws != WORKSPACE {
                return Err(RpcError::invalid_params(format!(
                    "unknown workspace {ws:?}; the only one is {WORKSPACE:?}"
                )));
            }
            let id = store.create_session(user, ws).map_err(RpcError::failed)?;
            Ok(json!({"sessionId": id}))
        }
        "session.list" => {
            let sessions = store
                .list_sessions(user, str_param(params, "workspaceId")?)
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
                .submit(user, session, text.to_string())
                .map_err(RpcError::failed)?;
            Ok(json!({"turnId": turn}))
        }
        "turn.interrupt" => {
            agent
                .interrupt(user, str_param(params, "turnId")?)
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
                .check_session(user, session)
                .map_err(RpcError::failed)?;
            // A seq past the end would otherwise hide live events until the log caught up.
            let after = after.min(store.last_seq(session).map_err(RpcError::failed)?);
            replay(agent, peer, subs, session, Some(after)).map_err(RpcError::failed)?;
            Ok(json!({}))
        }
        _ => Err(RpcError::not_found(method)),
    }
}
