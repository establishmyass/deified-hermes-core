//! M2 acceptance: hermesd runs this plugin in its bubblewrap sandbox, and an agent turn edits a
//! file and runs the tests in a git repo. Also proves what the sandbox denies. The model is a fake
//! OpenAI-compatible server (the pattern from core/tests/turn.rs), or a real one with `--ignored`.

use hermes_core::agent::Agent;
use hermes_core::channel;
use hermes_core::config::Config;
use hermes_core::identity::Identity;
use hermes_core::manifest::{Manifest, Plugin};
use hermes_core::model::Router;
use hermes_core::peer::{Incoming, Peer};
use hermes_core::plugin::PluginProcess;
use hermes_core::store::Store;
use hermes_core::tools::Tools;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::UnboundedReceiver;

/// A fresh git repo whose test fails: `add` subtracts.
fn repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hermes-m2-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("calc.sh"), "add() { echo $(($1 - $2)); }\n").unwrap();
    std::fs::write(
        dir.join("test.sh"),
        ". ./calc.sh\nif [ \"$(add 2 3)\" = 5 ]; then echo PASS; else echo \"FAIL: add 2 3 gave $(add 2 3)\"; exit 1; fi\n",
    )
    .unwrap();
    let git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dir)
        .status();
    assert!(git.unwrap().success(), "git init");
    dir.canonicalize().unwrap()
}

/// The real plugins/code-tools manifest, pointed at the binary cargo built for this test.
fn code_tools() -> Plugin {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let mut manifest =
        Manifest::parse(&std::fs::read_to_string(dir.join("plugin.toml")).unwrap()).unwrap();
    manifest.command[0] = env!("CARGO_BIN_EXE_hermes-code-tools").into();
    Plugin { dir, manifest }
}

/// Spawns the plugin in its sandbox and lists its tools.
async fn start(p: &Plugin, workspace: &Path) -> (PluginProcess, Tools) {
    let (proc, mut incoming) = PluginProcess::spawn(p, Some(workspace)).unwrap();
    tokio::spawn(async move { while incoming.recv().await.is_some() {} });
    proc.initialize(p, "").await.unwrap();
    let mut tools = Tools::default();
    assert_eq!(
        tools
            .register(&p.manifest.id, proc.peer.clone())
            .await
            .unwrap(),
        5
    );
    (proc, tools)
}

async fn run(tools: &Tools, command: &str) -> (String, bool) {
    tools
        .call("run_command", &json!({"command": command}).to_string())
        .await
}

#[tokio::test]
async fn sandbox_denies_what_the_manifest_does_not_grant() {
    let ws = repo("deny");
    let p = code_tools();
    let (proc, tools) = start(&p, &ws).await;

    // Files outside the grants are not there; the workspace is.
    let outside = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../Cargo.toml")
        .canonicalize()
        .unwrap();
    let (out, failed) = run(&tools, &format!("cat {}", outside.display())).await;
    assert!(failed && out.contains("No such file"), "{out}");
    assert!(!out.contains("[workspace]"));
    let (out, failed) = run(&tools, "cat calc.sh").await;
    assert!(!failed && out.starts_with("add()"), "{out}");

    // The workspace is writable; the plugin's own files and the repo's .git are not.
    let (out, failed) = run(&tools, "touch made-here").await;
    assert!(!failed, "{out}");
    assert!(ws.join("made-here").exists());
    for target in [
        p.dir.join("probe"),
        ws.join(".git/hooks/pre-commit"),
        "/probe".into(),
    ] {
        let (out, failed) = run(&tools, &format!("touch {}", target.display())).await;
        assert!(failed && out.contains("Read-only file system"), "{out}");
    }

    // No network: the host's loopback listener is unreachable from the plugin's own namespace.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (out, failed) = run(
        &tools,
        &format!("bash -c 'echo hi > /dev/tcp/127.0.0.1/{port}'"),
    )
    .await;
    assert!(failed, "{out}");
    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err(), "the plugin reached the host");

    // Undeclared environment, like HOME and any secret, stays outside.
    let (out, failed) = run(&tools, "printenv HOME").await;
    assert!(failed, "{out}");
    proc.shutdown().await;
}

#[tokio::test]
async fn grants_open_exactly_what_they_name() {
    let ws = repo("grant");
    let mut p = code_tools();
    p.manifest.capabilities.network = vec!["connect:127.0.0.1".into()];
    p.manifest.capabilities.secrets = vec!["HOME".into()];
    let (proc, tools) = start(&p, &ws).await;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (out, failed) = run(
        &tools,
        &format!("bash -c 'echo hi > /dev/tcp/127.0.0.1/{port}'"),
    )
    .await;
    assert!(!failed, "{out}");
    assert!(listener.accept().is_ok());

    let (out, failed) = run(&tools, "printenv HOME").await;
    assert!(
        !failed && out.starts_with(&std::env::var("HOME").unwrap()),
        "{out}"
    );
    proc.shutdown().await;
}

#[tokio::test]
async fn interrupting_a_turn_kills_its_running_command() {
    let ws = repo("cancel");
    let (proc, tools) = start(&code_tools(), &ws).await;
    let tools = std::sync::Arc::new(tools);
    let t = tools.clone();
    let call = tokio::spawn(async move { run(&t, "sleep 3; touch late").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    call.abort(); // what turn.interrupt does to the turn that is waiting on the call

    // The plugin is free at once, not after the sleep, and the command never finishes.
    let started = std::time::Instant::now();
    let (out, failed) = run(&tools, "echo next").await;
    assert!(!failed && out.starts_with("next"), "{out}");
    assert!(started.elapsed() < Duration::from_secs(2), "still busy");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!ws.join("late").exists());
    proc.shutdown().await;
}

#[tokio::test]
async fn file_tools_refuse_a_fifo_instead_of_blocking() {
    let ws = repo("fifo");
    let (proc, tools) = start(&code_tools(), &ws).await;
    let (out, failed) = run(&tools, "mkfifo ff").await;
    assert!(!failed, "{out}");
    for (tool, args) in [
        ("read_file", json!({"path": "ff"})),
        ("write_file", json!({"path": "ff", "content": "x"})),
        (
            "edit_file",
            json!({"path": "ff", "old_string": "a", "new_string": "b"}),
        ),
    ] {
        let args = args.to_string();
        let (out, failed) = tokio::time::timeout(Duration::from_secs(5), tools.call(tool, &args))
            .await
            .unwrap_or_else(|_| panic!("{tool} blocked on a FIFO"));
        assert!(failed, "{tool}: {out}");
    }
    // Requests are served one at a time, so a blocked file tool would hold this one too.
    let (out, failed) = run(&tools, "echo alive").await;
    assert!(!failed && out.starts_with("alive"), "{out}");
    proc.shutdown().await;
}

#[test]
fn refuses_to_start_without_a_sandbox() {
    let ws = repo("refuse");
    let mut p = code_tools();
    p.manifest.capabilities.fs.push(Manifest::parse(
        "id = \"x.y\"\nversion = \"1\"\nkind = \"tool\"\ncommand = [\"x\"]\n[capabilities]\nfs = [{ path = \"/nonexistent/hermes\", access = \"r\" }]",
    )
    .unwrap()
    .capabilities
    .fs
    .remove(0));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _guard = rt.enter();
    let err = PluginProcess::spawn(&p, Some(&ws))
        .err()
        .expect("started without its grant")
        .to_string();
    assert!(
        err.contains("could not create the sandbox") && err.contains("/nonexistent/hermes"),
        "{err}"
    );
    let err = PluginProcess::spawn(&code_tools(), None)
        .err()
        .expect("started without a workspace")
        .to_string();
    assert!(err.contains("needs `workspace`"), "{err}");
}

fn pipe() -> (
    (Peer, UnboundedReceiver<Incoming>),
    (Peer, UnboundedReceiver<Incoming>),
) {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    (Peer::new(ar, aw), Peer::new(br, bw))
}

/// A fake model that fixes the repo from `repo()`: run the test, fix `add`, rerun, report.
/// Each request's step is the number of tool results it already carries.
async fn fake_model() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let body = read_request_body(&mut sock).await;
                let step = body["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|m| m["role"] == "tool")
                    .count();
                let call = |name: &str, args: Value| {
                    json!({"tool_calls": [{"index": 0, "id": format!("call_{step}"),
                           "function": {"name": name, "arguments": args.to_string()}}]})
                };
                let (delta, finish) = match step {
                    0 | 2 => (
                        call("run_command", json!({"command": "sh test.sh"})),
                        "tool_calls",
                    ),
                    1 => (
                        call(
                            "edit_file",
                            json!({"path": "calc.sh", "old_string": "$1 - $2", "new_string": "$1 + $2"}),
                        ),
                        "tool_calls",
                    ),
                    _ => (
                        json!({"content": "Fixed: add subtracted. test.sh passes."}),
                        "stop",
                    ),
                };
                let chunk = |d: Value, f: Value| {
                    format!(
                        "data: {}\n\n",
                        json!({"choices": [{"index": 0, "delta": d, "finish_reason": f}]})
                    )
                };
                let out = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}{}data: [DONE]\n\n",
                    chunk(delta, Value::Null),
                    chunk(json!({}), json!(finish)),
                );
                sock.write_all(out.as_bytes()).await.unwrap();
            });
        }
    });
    url
}

async fn read_request_body(sock: &mut tokio::net::TcpStream) -> Value {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        buf.extend_from_slice(&tmp[..n]);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            assert!(n > 0, "connection closed mid-request");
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

/// Runs one turn through a channel and returns its stored events, printing them when `live`.
async fn turn(ws: &Path, base_url: &str, model: &str, prompt: &str, live: bool) -> Vec<Value> {
    let cfg = Config::parse(&format!(
        "workspace = {ws:?}\n[[providers]]\nid = \"m\"\nkind = \"openai\"\nbase_url = \"{base_url}\"\n[models]\ndefault = [\"m:{model}\"]\n"
    ))
    .unwrap();
    let p = code_tools();
    let (proc, tools) = start(&p, cfg.workspace.as_deref().unwrap()).await;
    let store = Store::open_in_memory().unwrap();
    let identity = Arc::new(Identity::new(&cfg.identity, &store).unwrap());
    let token = identity.issue_login(&store, "owner").unwrap().token;
    let agent = Agent::new(store, Router::new(&cfg).unwrap(), tools);
    let ((core_side, core_in), (ch, mut rx)) = pipe();
    tokio::spawn(channel::serve(agent, identity, core_side, core_in));

    let r = ch
        .request(
            "session.create",
            json!({"token": token, "workspaceId": "default"}),
        )
        .await
        .unwrap();
    let sid = r["sessionId"].as_str().unwrap();
    ch.request(
        "events.subscribe",
        json!({"token": token, "sessionId": sid, "afterSeq": 0}),
    )
    .await
    .unwrap();
    ch.request(
        "turn.submit",
        json!({"token": token, "sessionId": sid, "input": {"text": prompt}}),
    )
    .await
    .unwrap();

    let mut stored = Vec::new();
    let collect = async {
        while let Some(m) = rx.recv().await {
            let e = m.params;
            if live {
                match e["type"].as_str().unwrap() {
                    "message.delta" | "reasoning.delta" => {
                        eprint!("{}", e["data"]["text"].as_str().unwrap())
                    }
                    t => eprintln!("\n[{t}] {}", e["data"]),
                }
            }
            if e["seq"].is_null() {
                continue;
            }
            let done = matches!(
                e["type"].as_str(),
                Some("turn.completed" | "turn.failed" | "turn.interrupted")
            );
            stored.push(e);
            if done {
                return;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(if live { 600 } else { 30 }), collect)
        .await
        .expect("turn did not end");
    proc.shutdown().await;
    stored
}

#[tokio::test]
async fn agent_fixes_a_failing_test_in_the_sandbox() {
    let ws = repo("fix");
    let url = fake_model().await;
    let events = turn(&ws, &url, "fake", "Make test.sh pass.", false).await;

    let results: Vec<(&str, &str, bool)> = events
        .iter()
        .filter(|e| e["type"] == "tool.result")
        .map(|e| {
            let d = &e["data"];
            (
                d["name"].as_str().unwrap(),
                d["content"].as_str().unwrap(),
                d["isError"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(results.len(), 3, "{results:#?}");
    assert_eq!(
        results[0],
        (
            "run_command",
            "FAIL: add 2 3 gave -1\n\n[exit code 1]",
            true
        )
    );
    assert_eq!(results[1], ("edit_file", "edited calc.sh", false));
    assert_eq!(results[2], ("run_command", "PASS\n\n[exit code 0]", false));
    assert_eq!(events.last().unwrap()["type"], "turn.completed");
    assert_eq!(
        std::fs::read_to_string(ws.join("calc.sh")).unwrap(),
        "add() { echo $(($1 + $2)); }\n"
    );
}

/// Against a real model. Run with:
///   HERMES_LIVE_URL=http://127.0.0.1:8080/v1 HERMES_LIVE_MODEL=inkblot-2-mini \
///   cargo test -p hermes-code-tools --test sandbox live -- --ignored --nocapture
#[tokio::test]
#[ignore = "needs a running model server"]
async fn live() {
    let url = std::env::var("HERMES_LIVE_URL").unwrap_or("http://127.0.0.1:8080/v1".into());
    let model = std::env::var("HERMES_LIVE_MODEL").unwrap_or("inkblot-2-mini".into());
    let ws = repo("live");
    let prompt = "This repo's test, test.sh, fails. Run it with `sh test.sh`, fix the bug, then run it again to confirm it passes.";
    let events = turn(&ws, &url, &model, prompt, true).await;
    assert_eq!(events.last().unwrap()["type"], "turn.completed");
    let calc = std::fs::read_to_string(ws.join("calc.sh")).unwrap();
    eprintln!("\ncalc.sh is now: {calc}");
    let check = Command::new("sh")
        .arg("test.sh")
        .current_dir(&ws)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "test.sh still fails: {}",
        String::from_utf8_lossy(&check.stdout)
    );
}
