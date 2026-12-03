//! Serves the hermes/0 channel methods (docs/PROTOCOL.md) to one connected channel plugin.

use crate::agent::{Agent, WORKSPACE};
use crate::identity::{CodeRequired, CodeUsed, Denied, Identity, Login};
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
                    Err(broadcast::error::RecvError::Lagged(_)) => catch_up(&agent, &peer, &subs),
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    };
    while let Some(m) = incoming.recv().await {
        let result = handle(&agent, &identity, &subs, &m.method, &m.params);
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
            return; // already sent: in a subscribe reply or by catch_up
        }
        *last = seq;
    }
    let _ = peer.notify("event", e.to_wire());
}

/// Sends the stored events the channel missed while it lagged behind the agent.
fn catch_up(agent: &Agent, peer: &Peer, subs: &Subs) {
    for (session, last) in subs.lock().unwrap().iter_mut() {
        for e in agent
            .store()
            .events_after(session, *last)
            .unwrap_or_default()
        {
            *last = e.seq.unwrap_or(*last);
            let _ = peer.notify("event", e.to_wire());
        }
    }
}

fn str_param<'a>(params: &'a Value, name: &str) -> Result<&'a str, RpcError> {
    params[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::invalid_params(format!("missing string param {name:?}")))
}

/// Identity checks fail as "unauthenticated", "code required" when 2FA needs a code, or "code
/// used" when the code's time step already let someone in; anything else is a plain failure.
fn fail(e: anyhow::Error) -> RpcError {
    if e.is::<Denied>() {
        RpcError::unauthenticated(e)
    } else if e.is::<CodeRequired>() {
        RpcError::code_required(e)
    } else if e.is::<CodeUsed>() {
        RpcError::code_used(e)
    } else {
        RpcError::failed(e)
    }
}

/// Answers the only methods that work without a login token; None for any other method.
fn handle_public(
    identity: &Identity,
    store: &Store,
    method: &str,
    params: &Value,
) -> Result<Option<Value>, RpcError> {
    let token = params["token"].as_str().unwrap_or_default();
    let login = |l: Login| Some(json!({"token": l.token, "expiresAt": l.expires_at}));
    Ok(match method {
        "identity.status" => {
            let owner = store.owner().map_err(fail)?;
            let authenticated = identity.user(store, token).is_ok();
            Some(json!({
                "needsSetup": owner.is_none(),
                "needsSetupCode": owner.is_none() && identity.setup_code().is_some(),
                "totpEnabled": owner.as_ref().is_some_and(|o| o.totp_secret.is_some()),
                "authenticated": authenticated,
                // Only to the owner: it is half of what signing in takes.
                "username": owner.filter(|_| authenticated).map(|o| o.username),
            }))
        }
        "identity.setup" => login(
            identity
                .setup(
                    store,
                    params["setupCode"].as_str(),
                    str_param(params, "username")?,
                    str_param(params, "password")?,
                )
                .map_err(fail)?,
        ),
        "identity.login" => {
            let code = params["totp"].as_str().filter(|c| !c.is_empty());
            login(
                identity
                    .login(
                        store,
                        str_param(params, "username")?,
                        str_param(params, "password")?,
                        code,
                    )
                    .map_err(fail)?,
            )
        }
        "identity.logout" => {
            identity.logout(store, token).map_err(fail)?;
            Some(json!({}))
        }
        _ => None,
    })
}

fn handle(
    agent: &Arc<Agent>,
    identity: &Identity,
    subs: &Subs,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let store = agent.store();
    if let Some(reply) = handle_public(identity, store, method, params)? {
        return Ok(reply);
    }
    let token = params["token"].as_str().unwrap_or_default();
    let (user, expires_at) = &identity.user(store, token).map_err(fail)?;
    match method {
        "identity.totp.begin" => {
            let (secret, uri) = identity.totp_begin(store).map_err(fail)?;
            Ok(json!({"secret": secret, "uri": uri}))
        }
        "identity.totp.enable" => identity
            .totp_enable(
                store,
                token,
                str_param(params, "password")?,
                str_param(params, "code")?,
            )
            .map(|()| json!({}))
            .map_err(fail),
        "identity.totp.disable" => identity
            .totp_disable(
                store,
                str_param(params, "password")?,
                str_param(params, "code")?,
            )
            .map(|()| json!({}))
            .map_err(fail),
        "identity.logout.all" => identity.logout_all(store).map(|()| json!({})).map_err(fail),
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
            // Under the lock `forward` takes, so every event stored after this read goes out live.
            // Stored events travel in the reply: as notifications, a live one could overtake them.
            let mut subs = subs.lock().unwrap();
            if !subs.contains_key(session) {
                let last = store.last_seq(session).map_err(RpcError::failed)?;
                subs.insert(session.to_string(), last);
            }
            let events = store
                .events_after(session, after)
                .map_err(RpcError::failed)?;
            let events: Vec<Value> = events.iter().map(Event::to_wire).collect();
            Ok(json!({"events": events, "expiresAt": expires_at}))
        }
        _ => Err(RpcError::not_found(method)),
    }
}
