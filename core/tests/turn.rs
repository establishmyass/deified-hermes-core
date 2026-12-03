//! M1 acceptance: a logged-in channel runs full turns through the core, with a model and an MCP tool.
//! The model is a fake OpenAI-compatible server, or a real one with `cargo test -- --ignored`.

use hermes_core::agent::Agent;
use hermes_core::channel;
use hermes_core::config::Config;
use hermes_core::identity::Identity;
use hermes_core::model::Router;
use hermes_core::peer::{Incoming, Peer};
use hermes_core::store::Store;
use hermes_core::tools::Tools;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::UnboundedReceiver;

fn pipe() -> (
    (Peer, UnboundedReceiver<Incoming>),
    (Peer, UnboundedReceiver<Incoming>),
) {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    (Peer::new(ar, aw), Peer::new(br, bw))
}

/// An MCP server with one tool, `echo`, that returns its `text` argument.
async fn echo_tool() -> Tools {
    let ((core_side, _), (tool_side, mut incoming)) = pipe();
    tokio::spawn(async move {
        while let Some(m) = incoming.recv().await {
            let Some(id) = m.id else { continue };
            let result = match m.method.as_str() {
                "tools/list" => {
                    json!({"tools": [{"name": "echo", "description": "Returns the text you give it.",
                    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}]})
                }
                "tools/call" => {
                    json!({"content": [{"type": "text", "text": m.params["arguments"]["text"]}], "isError": false})
                }
                _ => json!({}),
            };
            tool_side.respond(id, Ok(result)).unwrap();
        }
    });
    let mut tools = Tools::default();
    assert_eq!(tools.register("test.echo", core_side).await.unwrap(), 1);
    tools
}

#[derive(Clone, Copy)]
enum Script {
    /// First call: ask for echo("hi"). After a tool result: answer with what it returned.
    EchoThenAnswer,
    /// Stream one word, then stall forever.
    Hang,
}

/// A fake OpenAI-compatible server. Returns its base URL and the request bodies it received.
async fn fake_model(script: Script) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let body = read_request_body(&mut sock).await;
                log.lock().unwrap().push(body.clone());
                let chunk = |delta: Value, finish: Value| {
                    format!(
                        "data: {}\n\n",
                        json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
                    )
                };
                let mut out = String::from(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n",
                );
                let last = &body["messages"].as_array().unwrap().last().unwrap().clone();
                match script {
                    Script::Hang => {
                        out += &chunk(json!({"content": "Thinking"}), Value::Null);
                        sock.write_all(out.as_bytes()).await.unwrap();
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        return;
                    }
                    Script::EchoThenAnswer if last["role"] == "tool" => {
                        out += &chunk(json!({"content": "Echo said: "}), Value::Null);
                        out += &chunk(json!({"content": last["content"]}), Value::Null);
                        out += &chunk(json!({}), json!("stop"));
                    }
                    Script::EchoThenAnswer => {
                        out += &chunk(json!({"reasoning_content": "Use echo."}), Value::Null);
                        out += &chunk(
                            json!({"tool_calls": [{"index": 0, "id": "call_1", "function": {"name": "echo", "arguments": "{\"text\":"}}]}),
                            Value::Null,
                        );
                        out += &chunk(
                            json!({"tool_calls": [{"index": 0, "function": {"arguments": "\"hi\"}"}}]}),
                            Value::Null,
                        );
                        out += &chunk(json!({}), json!("tool_calls"));
                    }
                }
                out += "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n";
                sock.write_all(out.as_bytes()).await.unwrap();
            });
        }
    });
    (url, seen)
}

async fn read_request_body(sock: &mut tokio::net::TcpStream) -> Value {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        buf.extend_from_slice(&tmp[..n]);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().unwrap());
        if buf.len() >= end + 4 + len {
            return serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap();
        }
        assert!(n > 0, "connection closed mid-request");
    }
}

/// A test channel, logged in as the owner.
struct Channel {
    peer: Peer,
    token: String,
}

/// Starts the core with one model and the echo tool; returns a connected test channel.
async fn start_core(base_url: &str, model: &str) -> (Channel, UnboundedReceiver<Incoming>) {
    let cfg = Config::parse(&format!(
        "[[providers]]\nid = \"m\"\nkind = \"openai\"\nbase_url = \"{base_url}\"\n[models]\ndefault = [\"m:{model}\"]\n"
    ))
    .unwrap();
    let store = Store::open_in_memory().unwrap();
    let identity = Arc::new(Identity::new(&store, true).unwrap());
    let agent = Agent::new(store, Router::new(&cfg).unwrap(), echo_tool().await);
    let token = identity.issue_login(agent.store(), "owner").unwrap().token;
    let ((core_side, core_in), (peer, rx)) = pipe();
    tokio::spawn(channel::serve(agent, identity, core_side, core_in));
    (Channel { peer, token }, rx)
}

/// Calls the core with the channel's login token.
async fn req(ch: &Channel, method: &str, mut params: Value) -> anyhow::Result<Value> {
    params["token"] = json!(ch.token);
    tokio::time::timeout(Duration::from_secs(10), ch.peer.request(method, params))
        .await
        .expect("request timed out")
}

async fn new_session(ch: &Channel) -> String {
    let r = req(ch, "session.create", json!({"workspaceId": "default"}))
        .await
        .unwrap();
    let sid = r["sessionId"].as_str().unwrap().to_string();
    req(
        ch,
        "events.subscribe",
        json!({"sessionId": sid, "afterSeq": 0}),
    )
    .await
    .unwrap();
    sid
}

/// Collects `event` params until `stop` matches one, printing as it goes when `live`.
async fn events_until(
    rx: &mut UnboundedReceiver<Incoming>,
    secs: u64,
    live: bool,
    stop: impl Fn(&Value) -> bool,
) -> Vec<Value> {
    let mut out = Vec::new();
    let collect = async {
        while let Some(m) = rx.recv().await {
            assert_eq!(m.method, "event");
            if live {
                match m.params["type"].as_str().unwrap() {
                    "message.delta" | "reasoning.delta" => {
                        eprint!("{}", m.params["data"]["text"].as_str().unwrap())
                    }
                    t => eprintln!("\n[{t}] {}", m.params["data"]),
                }
            }
            let done = stop(&m.params);
            out.push(m.params);
            if done {
                return;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(secs), collect)
        .await
        .expect("timed out waiting for events");
    out
}

fn stored_types(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .filter(|e| !e["seq"].is_null())
        .map(|e| e["type"].as_str().unwrap())
        .collect()
}

fn turn_ended(e: &Value) -> bool {
    matches!(
        e["type"].as_str(),
        Some("turn.completed" | "turn.failed" | "turn.interrupted")
    )
}

#[tokio::test]
async fn full_turn_with_tool() {
    let (url, seen) = fake_model(Script::EchoThenAnswer).await;
    let (ch, mut rx) = start_core(&url, "fake").await;
    let sid = new_session(&ch).await;

    req(
        &ch,
        "turn.submit",
        json!({"sessionId": sid, "input": {"text": "Say hi with echo."}}),
    )
    .await
    .unwrap();
    let events = events_until(&mut rx, 10, false, turn_ended).await;

    assert_eq!(
        stored_types(&events),
        [
            "turn.started",
            "message.completed",
            "tool.result",
            "message.completed",
            "turn.completed"
        ]
    );
    let stored: Vec<&Value> = events.iter().filter(|e| !e["seq"].is_null()).collect();
    assert_eq!(
        stored[1]["data"]["toolCalls"][0],
        json!({"id": "call_1", "name": "echo", "arguments": "{\"text\":\"hi\"}"})
    );
    assert_eq!(stored[1]["data"]["reasoning"], "Use echo.");
    assert_eq!(stored[2]["data"]["content"], "hi");
    assert_eq!(stored[3]["data"]["text"], "Echo said: hi");
    assert_eq!(
        stored[4]["data"]["usage"],
        json!({"input": 20, "output": 10})
    );
    let deltas: String = events
        .iter()
        .filter(|e| e["type"] == "message.delta")
        .map(|e| e["data"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(deltas, "Echo said: hi");

    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["tools"][0]["function"]["name"], "echo");
    assert_eq!(
        requests[1]["messages"].as_array().unwrap().last().unwrap()["tool_call_id"],
        "call_1"
    );

    // A channel that (re)connects gets the stored log without the deltas, in the reply, so no
    // live event can overtake it. The reply also says when the login ends.
    let r = req(
        &ch,
        "events.subscribe",
        json!({"sessionId": sid, "afterSeq": 0}),
    )
    .await
    .unwrap();
    let replayed = r["events"].as_array().unwrap();
    assert_eq!(stored_types(replayed), stored_types(&events));
    assert_eq!(replayed.len(), 5);
    assert!(r["expiresAt"].as_i64().unwrap() > stored[4]["at"].as_i64().unwrap());
    assert!(
        rx.try_recv().is_err(),
        "the replay was also sent as notifications"
    );

    // A subscriber that claims to be ahead of the log still gets new live events.
    let s2 = req(&ch, "session.create", json!({"workspaceId": "default"}))
        .await
        .unwrap()["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    req(
        &ch,
        "events.subscribe",
        json!({"sessionId": s2, "afterSeq": 99999}),
    )
    .await
    .unwrap();
    req(
        &ch,
        "turn.submit",
        json!({"sessionId": s2, "input": {"text": "again"}}),
    )
    .await
    .unwrap();
    let first = events_until(&mut rx, 5, false, |_| true).await;
    assert_eq!(first[0]["type"], "turn.started");
}

#[tokio::test]
async fn one_turn_at_a_time_and_interrupt() {
    let (url, seen) = fake_model(Script::Hang).await;
    let (ch, mut rx) = start_core(&url, "fake").await;
    let sid = new_session(&ch).await;

    let r = req(
        &ch,
        "turn.submit",
        json!({"sessionId": sid, "input": {"text": "go"}}),
    )
    .await
    .unwrap();
    let turn = r["turnId"].as_str().unwrap().to_string();
    events_until(&mut rx, 5, false, |e| e["type"] == "message.delta").await;

    let busy = req(
        &ch,
        "turn.submit",
        json!({"sessionId": sid, "input": {"text": "again"}}),
    )
    .await;
    assert!(busy.unwrap_err().to_string().contains("already running"));

    req(&ch, "turn.interrupt", json!({"turnId": turn}))
        .await
        .unwrap();
    let end = events_until(&mut rx, 5, false, turn_ended).await;
    assert_eq!(end.last().unwrap()["type"], "turn.interrupted");
    assert!(
        req(&ch, "turn.interrupt", json!({"turnId": turn}))
            .await
            .is_err()
    );

    assert!(
        req(&ch, "session.create", json!({"workspaceId": "other"}))
            .await
            .is_err()
    );

    // The session is free again, and the model sees the stopped request as answered,
    // so it won't resume it.
    req(
        &ch,
        "turn.submit",
        json!({"sessionId": sid, "input": {"text": "next"}}),
    )
    .await
    .unwrap();
    events_until(&mut rx, 5, false, |e| e["type"] == "message.delta").await;
    let second = seen.lock().unwrap()[1].clone();
    let roles: Vec<_> = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["role"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(roles, ["system", "user", "assistant", "user"]);

    // Bad input is rejected at the boundary.
    for params in [
        json!({"sessionId": sid, "input": {"text": "  "}}),
        json!({"sessionId": sid}),
    ] {
        assert!(req(&ch, "turn.submit", params).await.is_err());
    }
    assert!(
        req(
            &ch,
            "events.subscribe",
            json!({"sessionId": sid, "afterSeq": "x"})
        )
        .await
        .is_err()
    );
    assert!(
        req(
            &ch,
            "turn.submit",
            json!({"sessionId": "nope", "input": {"text": "x"}})
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn calls_need_a_login() {
    let (mut ch, _rx) = start_core("http://127.0.0.1:9/v1", "unused").await;
    let unauthenticated = |r: anyhow::Result<Value>| r.unwrap_err().to_string().contains("-32001");
    assert_eq!(
        req(&ch, "identity.status", json!({})).await.unwrap(),
        json!({"needsSetup": true, "needsSetupCode": true, "totpEnabled": false,
               "authenticated": true, "username": null})
    );
    // Logging in needs an account, and creating it needs the setup code here.
    let account = json!({"username": "ada", "password": "correct horse battery"});
    assert!(unauthenticated(
        req(&ch, "identity.login", account.clone()).await
    ));
    let mut setup = account;
    setup["setupCode"] = "nope".into();
    assert!(unauthenticated(req(&ch, "identity.setup", setup).await));

    req(&ch, "identity.logout", json!({})).await.unwrap();
    assert!(unauthenticated(
        req(&ch, "session.create", json!({"workspaceId": "ws"})).await
    ));
    ch.token = "forged".into();
    // Every method but identity.{status,setup,login,logout} needs a login, 2FA changes included.
    for method in [
        "identity.logout.all",
        "session.create",
        "session.list",
        "turn.submit",
        "turn.interrupt",
        "events.subscribe",
        "identity.totp.begin",
        "identity.totp.enable",
        "identity.totp.disable",
    ] {
        let params = json!({"workspaceId": "default", "sessionId": "s", "turnId": "t",
            "input": {"text": "x"}, "afterSeq": 0, "password": "correct horse battery", "code": "123456"});
        assert!(
            unauthenticated(req(&ch, method, params).await),
            "{method} ran without a login"
        );
    }
    assert_eq!(
        req(&ch, "identity.status", json!({})).await.unwrap()["authenticated"],
        false
    );
}

/// Against a real model. Run with:
///   HERMES_LIVE_URL=http://127.0.0.1:8080/v1 HERMES_LIVE_MODEL=inkblot-2-mini \
///   cargo test -p hermes-core --test turn live -- --ignored --nocapture
#[tokio::test]
#[ignore = "needs a running model server"]
async fn live() {
    let url = std::env::var("HERMES_LIVE_URL").unwrap_or("http://127.0.0.1:8080/v1".into());
    let model = std::env::var("HERMES_LIVE_MODEL").unwrap_or("inkblot-2-mini".into());
    let (ch, mut rx) = start_core(&url, &model).await;
    let sid = new_session(&ch).await;
    let prompt = "Call the echo tool with the text 'hello from hermes', then tell me exactly what it returned.";
    req(
        &ch,
        "turn.submit",
        json!({"sessionId": sid, "input": {"text": prompt}}),
    )
    .await
    .unwrap();
    let events = events_until(&mut rx, 300, true, turn_ended).await;
    assert_eq!(
        events.last().unwrap()["type"],
        "turn.completed",
        "{:#}",
        events.last().unwrap()
    );
}
