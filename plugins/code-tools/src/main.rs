//! Code-development tools as an MCP server over stdio: `hermes-code-tools <workspace>`.
//! Every path is relative to the workspace. hermesd runs this in a bubblewrap sandbox, which is
//! the real boundary; the path checks here keep the tools' contract honest inside it.

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

const PROTOCOL: &str = "2025-06-18";
const MAX_READ: u64 = 1 << 20;
/// Bytes of command output kept from each end; the middle is dropped.
const KEEP: usize = 16 * 1024;
const DEFAULT_TIMEOUT: u64 = 60;
/// Stays under hermesd's 120 s tool-call timeout.
const MAX_TIMEOUT: u64 = 110;

/// The request being handled, and the ids hermesd gave up on (MCP `notifications/cancelled`).
/// A command running for a cancelled request is killed.
static REQUESTS: Mutex<(Value, Vec<Value>)> = Mutex::new((Value::Null, Vec::new()));

type Run = fn(&Path, &Value) -> Result<String, String>;

struct Tool {
    name: &'static str,
    description: &'static str,
    /// (name, JSON type, description, required)
    params: &'static [(&'static str, &'static str, &'static str, bool)],
    run: Run,
}

const PATH: (&str, &str, &str, bool) = ("path", "string", "Relative to the workspace root", true);

const TOOLS: &[Tool] = &[
    Tool {
        name: "read_file",
        description: "Read a UTF-8 text file (up to 1 MiB).",
        params: &[PATH],
        run: read_file,
    },
    Tool {
        name: "write_file",
        description: "Create or overwrite a file, creating parent directories.",
        params: &[PATH, ("content", "string", "The whole new file", true)],
        run: write_file,
    },
    Tool {
        name: "edit_file",
        description: "Replace old_string with new_string in a file. old_string must match exactly once; include enough surrounding text to make it unique.",
        params: &[
            PATH,
            ("old_string", "string", "Exact text to replace", true),
            ("new_string", "string", "Replacement text", true),
        ],
        run: edit_file,
    },
    Tool {
        name: "search",
        description: "Search the workspace's files (tracked and untracked, not ignored) for a literal string. Returns path:line:text.",
        params: &[
            ("query", "string", "Literal text to find", true),
            (
                "path",
                "string",
                "Directory or file to search, relative to the workspace root; default all",
                false,
            ),
        ],
        run: search,
    },
    Tool {
        name: "run_command",
        description: "Run a shell command (sh -c) in the workspace root. Returns its combined stdout and stderr (middle dropped past 32 KiB) and exit code.",
        params: &[
            ("command", "string", "Shell command line", true),
            (
                "timeout_secs",
                "integer",
                "Kill it after this many seconds; default 60, max 110",
                false,
            ),
        ],
        run: run_command,
    },
];

fn main() {
    let Some(root) = std::env::args().nth(1) else {
        eprintln!("usage: hermes-code-tools <workspace>");
        std::process::exit(2);
    };
    let root = match std::fs::canonicalize(&root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hermes-code-tools: workspace {root}: {e}");
            std::process::exit(2);
        }
    };
    // Requests run one at a time; this thread keeps reading so a cancel reaches a running command.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let msg = serde_json::from_str::<Value>(&line);
            if let Ok(m) = &msg
                && m["method"] == "notifications/cancelled"
            {
                REQUESTS
                    .lock()
                    .unwrap()
                    .1
                    .push(m["params"]["requestId"].clone());
            } else if tx.send(msg).is_err() {
                break;
            }
        }
    });
    let mut out = std::io::stdout().lock();
    for msg in rx {
        let reply = match msg {
            Ok(msg) => {
                REQUESTS.lock().unwrap().0 = msg["id"].clone();
                let reply = handle(&root, &msg);
                REQUESTS.lock().unwrap().1.retain(|id| *id != msg["id"]);
                reply
            }
            Err(_) => Some(error(Value::Null, -32700, "parse error")),
        };
        if let Some(reply) = reply
            && writeln!(out, "{reply}").and_then(|_| out.flush()).is_err()
        {
            break;
        }
    }
}

/// Returns the reply to a request, or None for a notification.
fn handle(root: &Path, msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hermes-code-tools", "version": env!("CARGO_PKG_VERSION")},
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": TOOLS.iter().map(schema).collect::<Vec<_>>()}),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or_default();
            let Some(tool) = TOOLS.iter().find(|t| t.name == name) else {
                return Some(error(id, -32602, &format!("unknown tool {name:?}")));
            };
            let (text, is_error) = match (tool.run)(root, &msg["params"]["arguments"]) {
                Ok(t) => (t, false),
                Err(t) => (t, true),
            };
            json!({"content": [{"type": "text", "text": text}], "isError": is_error})
        }
        _ => return Some(error(id, -32601, "method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn schema(t: &Tool) -> Value {
    let props: serde_json::Map<String, Value> = t
        .params
        .iter()
        .map(|(n, ty, d, _)| (n.to_string(), json!({"type": ty, "description": d})))
        .collect();
    let required: Vec<&str> = t.params.iter().filter(|p| p.3).map(|p| p.0).collect();
    json!({"name": t.name, "description": t.description,
           "inputSchema": {"type": "object", "properties": props, "required": required}})
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn arg<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    args[name]
        .as_str()
        .ok_or_else(|| format!("missing string argument {name:?}"))
}

/// Maps a workspace-relative path to a real path inside the workspace. Rejects absolute paths,
/// `..`, and symlinks that lead outside.
fn resolve(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if !p
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!(
            "{rel:?}: use a path relative to the workspace, without '..'"
        ));
    }
    // Only the part that exists can hold symlinks: resolve it and keep the rest as given.
    let mut existing = root.join(p);
    let mut rest = Vec::new();
    while existing.symlink_metadata().is_err()
        && let Some(name) = existing.file_name()
    {
        rest.push(name.to_owned());
        existing.pop();
    }
    let real = existing.canonicalize().map_err(|e| format!("{rel}: {e}"))?;
    if !real.starts_with(root) {
        return Err(format!("{rel:?} leads outside the workspace"));
    }
    Ok(rest.iter().rev().fold(real, |acc, c| acc.join(c)))
}

fn read_file(root: &Path, a: &Value) -> Result<String, String> {
    let rel = arg(a, "path")?;
    let mut f = open(rel, &resolve(root, rel)?, OpenOptions::new().read(true))?;
    let len = f.metadata().map_err(|e| format!("{rel}: {e}"))?.len();
    if len > MAX_READ {
        return Err(format!("{rel} is {len} bytes; the limit is {MAX_READ}"));
    }
    let mut text = String::new();
    f.read_to_string(&mut text)
        .map_err(|e| format!("{rel}: {e}"))?;
    Ok(text)
}

fn write_file(root: &Path, a: &Value) -> Result<String, String> {
    let (rel, content) = (arg(a, "path")?, arg(a, "content")?);
    let path = resolve(root, rel)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{rel}: {e}"))?;
    }
    open(
        rel,
        &path,
        OpenOptions::new().write(true).create(true).truncate(true),
    )?
    .write_all(content.as_bytes())
    .map_err(|e| format!("{rel}: {e}"))?;
    Ok(format!("wrote {} bytes to {rel}", content.len()))
}

fn edit_file(root: &Path, a: &Value) -> Result<String, String> {
    let (rel, old, new) = (
        arg(a, "path")?,
        arg(a, "old_string")?,
        arg(a, "new_string")?,
    );
    if old.is_empty() {
        return Err("old_string is empty".into());
    }
    let mut f = open(
        rel,
        &resolve(root, rel)?,
        OpenOptions::new().read(true).write(true),
    )?;
    let mut text = String::new();
    f.read_to_string(&mut text)
        .map_err(|e| format!("{rel}: {e}"))?;
    let Some(at) = text.find(old) else {
        return Err(format!("old_string not found in {rel}"));
    };
    // Look again one character later, so overlapping matches count too.
    let next = at + text[at..].chars().next().map_or(1, char::len_utf8);
    if text[next..].contains(old) {
        return Err(format!(
            "old_string matches more than once in {rel}; include more context"
        ));
    }
    let edited = format!("{}{new}{}", &text[..at], &text[at + old.len()..]);
    f.set_len(0)
        .and_then(|_| f.write_all_at(edited.as_bytes(), 0))
        .map_err(|e| format!("{rel}: {e}"))?;
    Ok(format!("edited {rel}"))
}

/// Opens a regular file and refuses anything else. A FIFO would block the plugin, which serves
/// one request at a time, so O_NONBLOCK keeps the open from waiting, and the type is checked on
/// the opened file, so swapping the path afterwards changes nothing.
fn open(rel: &str, path: &Path, opts: &mut OpenOptions) -> Result<File, String> {
    let f = opts
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("{rel}: {e}"))?;
    match f.metadata() {
        Ok(m) if m.is_file() => Ok(f),
        Ok(_) => Err(format!("{rel} is not a regular file")),
        Err(e) => Err(format!("{rel}: {e}")),
    }
}

fn search(root: &Path, a: &Value) -> Result<String, String> {
    let query = arg(a, "query")?;
    let rel = a["path"].as_str().unwrap_or(".");
    resolve(root, rel)?;
    let mut git = Command::new("git");
    git.args([
        "--literal-pathspecs",
        "grep",
        "-n",
        "-I",
        "-F",
        "--untracked",
        "-e",
    ])
    .arg(query)
    .args(["--", rel]);
    match run(root, git, DEFAULT_TIMEOUT)? {
        (out, Ended::Exit(0)) => Ok(out),
        (out, Ended::Exit(1)) if out.is_empty() => Ok("no matches".into()),
        (out, ended) => Err(format!("{out}\n[{ended}]")),
    }
}

fn run_command(root: &Path, a: &Value) -> Result<String, String> {
    let line = arg(a, "command")?;
    let secs = a["timeout_secs"]
        .as_u64()
        .unwrap_or(DEFAULT_TIMEOUT)
        .clamp(1, MAX_TIMEOUT);
    let mut sh = Command::new("sh");
    sh.arg("-c").arg(line);
    let (out, ended) = run(root, sh, secs)?;
    let text = format!("{out}\n[{ended}]");
    if matches!(ended, Ended::Exit(0)) {
        Ok(text)
    } else {
        Err(text)
    }
}

enum Ended {
    Exit(i32),
    Signal(i32),
    TimedOut(u64),
    Cancelled,
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Ended::Exit(c) => write!(f, "exit code {c}"),
            Ended::Signal(s) => write!(f, "killed by signal {s}"),
            Ended::TimedOut(s) => write!(f, "timed out after {s}s and was killed"),
            Ended::Cancelled => write!(f, "cancelled by hermesd and killed"),
        }
    }
}

/// Runs `cmd` in the workspace with stdout and stderr merged. When it exits, times out or its
/// request is cancelled, its whole process group is killed, so background jobs it left behind
/// can't hold the output open or keep changing the workspace.
fn run(root: &Path, mut cmd: Command, secs: u64) -> Result<(String, Ended), String> {
    let (mut reader, writer) = std::io::pipe().map_err(|e| e.to_string())?;
    let mut child = cmd
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(writer.try_clone().map_err(|e| e.to_string())?)
        .stderr(writer)
        .process_group(0)
        .spawn()
        .map_err(|e| format!("starting {:?}: {e}", cmd.get_program()))?;
    drop(cmd); // holds the pipe's write end, which would keep the output open
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut out = Output::default();
    let deadline = Instant::now() + Duration::from_secs(secs);
    let ended = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break match (s.code(), s.signal()) {
                (Some(c), _) => Ended::Exit(c),
                (None, sig) => Ended::Signal(sig.unwrap_or(0)),
            };
        }
        if Instant::now() >= deadline {
            break Ended::TimedOut(secs);
        }
        let cancelled = {
            let (current, cancelled) = &*REQUESTS.lock().unwrap();
            cancelled.contains(current)
        };
        if cancelled {
            break Ended::Cancelled;
        }
        match rx.recv_timeout(Duration::from_millis(10)) {
            Ok(chunk) => out.push(&chunk),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    // SAFETY: kill(2) on our own child's process group; no memory is involved.
    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    child.wait().map_err(|e| e.to_string())?; // reaps it if it was killed above
    // A process that left the group may still hold the pipe; don't wait on it for long.
    let grace = Instant::now() + Duration::from_secs(1);
    while let Ok(chunk) = rx.recv_timeout(grace.saturating_duration_since(Instant::now())) {
        out.push(&chunk);
    }
    Ok((out.text(), ended))
}

/// Command output, capped: the first and last `KEEP` bytes.
#[derive(Default)]
struct Output {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: usize,
}

impl Output {
    fn push(&mut self, b: &[u8]) {
        self.total += b.len();
        let (h, t) = b.split_at(KEEP.saturating_sub(self.head.len()).min(b.len()));
        self.head.extend_from_slice(h);
        self.tail.extend(t);
        let extra = self.tail.len().saturating_sub(KEEP);
        self.tail.drain(..extra);
    }

    fn text(self) -> String {
        let dropped = self.total - self.head.len() - self.tail.len();
        let mut s = String::from_utf8_lossy(&self.head).into_owned();
        if dropped > 0 {
            s += &format!("\n[... {dropped} bytes omitted ...]\n");
        }
        s += &String::from_utf8_lossy(&Vec::from(self.tail));
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hct-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn call(root: &Path, name: &str, args: Value) -> (String, bool) {
        let r = handle(
            root,
            &json!({"id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}),
        )
        .unwrap();
        let r = &r["result"];
        (
            r["content"][0]["text"].as_str().unwrap().to_string(),
            r["isError"].as_bool().unwrap(),
        )
    }

    #[test]
    fn handshake_and_errors() {
        let root = Path::new("/");
        let init = handle(
            root,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL);
        assert!(
            handle(
                root,
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .is_none()
        );
        let list = handle(root, &json!({"id": 2, "method": "tools/list"})).unwrap();
        let names: Vec<_> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "read_file",
                "write_file",
                "edit_file",
                "search",
                "run_command"
            ]
        );
        assert_eq!(
            handle(root, &json!({"id": 3, "method": "nope"})).unwrap()["error"]["code"],
            -32601
        );
        let unknown = json!({"id": 4, "method": "tools/call", "params": {"name": "nope"}});
        assert_eq!(handle(root, &unknown).unwrap()["error"]["code"], -32602);
    }

    #[test]
    fn paths_stay_in_the_workspace() {
        let root = workspace("paths");
        let outside = workspace("paths-outside");
        std::fs::write(outside.join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/x", root.join("dangling")).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("in")).unwrap();

        for bad in [
            "/etc/passwd",
            "../x",
            "sub/../../x",
            "out/secret",
            "out/new",
            "dangling",
        ] {
            assert!(resolve(&root, bad).is_err(), "accepted {bad}");
        }
        assert_eq!(resolve(&root, "in/a/b").unwrap(), root.join("sub/a/b"));
        assert_eq!(resolve(&root, "./new.txt").unwrap(), root.join("new.txt"));
        let (_, err) = call(
            &root,
            "write_file",
            json!({"path": "out/new", "content": "x"}),
        );
        assert!(err);
        assert!(!outside.join("new").exists());
    }

    #[test]
    fn files_round_trip_and_edit_needs_exactly_one_match() {
        let root = workspace("files");
        assert_eq!(
            call(
                &root,
                "write_file",
                json!({"path": "a/b.txt", "content": "aaa one two"})
            ),
            ("wrote 11 bytes to a/b.txt".into(), false)
        );
        let edit = |old: &str| {
            call(
                &root,
                "edit_file",
                json!({"path": "a/b.txt", "old_string": old, "new_string": "1"}),
            )
            .1
        };
        assert!(edit("three"), "no match");
        assert!(edit("aa"), "overlapping matches");
        assert!(edit(""), "empty");
        assert!(!edit("one"));
        assert_eq!(
            call(&root, "read_file", json!({"path": "a/b.txt"})),
            ("aaa 1 two".into(), false)
        );
    }

    #[test]
    fn commands_report_exit_codes_time_out_and_cap_output() {
        let root = workspace("run");
        let (out, err) = call(
            &root,
            "run_command",
            json!({"command": "echo hi; echo oops >&2; exit 3"}),
        );
        assert!(err);
        assert_eq!(out, "hi\noops\n\n[exit code 3]");

        let started = Instant::now();
        let (out, err) = call(
            &root,
            "run_command",
            json!({"command": "sleep 30 & echo started; sleep 30", "timeout_secs": 1}),
        );
        assert!(err);
        assert!(out.starts_with("started"), "{out}");
        assert!(
            out.ends_with("[timed out after 1s and was killed]"),
            "{out}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        let (out, err) = call(&root, "run_command", json!({"command": "seq 1 100000"}));
        assert!(!err);
        assert!(out.starts_with("1\n2\n"), "{out}");
        assert!(out.ends_with("99999\n100000\n\n[exit code 0]"));
        assert!(out.contains("bytes omitted"));
        assert!(out.len() < 2 * KEEP + 100);
    }
}
