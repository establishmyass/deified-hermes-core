//! Concurrent line-delimited JSON-RPC 2.0 over any byte stream (a plugin's stdio, or an in-memory pipe in tests).

use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

/// A message the other side started: a request (has an id, wants a reply) or a notification.
#[derive(Debug)]
pub struct Incoming {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

/// A JSON-RPC error object.
#[derive(Debug, Clone)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
        }
    }
    pub fn not_found(method: &str) -> Self {
        Self {
            code: -32601,
            message: format!("method not found: {method}"),
        }
    }
    pub fn failed(e: impl std::fmt::Display) -> Self {
        Self {
            code: -32000,
            message: format!("{e:#}"),
        }
    }
    /// No valid login token, or a rejected setup code, username, password or 2FA code.
    pub fn unauthenticated(e: impl std::fmt::Display) -> Self {
        Self {
            code: -32001,
            message: format!("{e:#}"),
        }
    }
    /// 2FA is on and the login gave no code.
    pub fn code_required(e: impl std::fmt::Display) -> Self {
        Self {
            code: -32002,
            message: format!("{e:#}"),
        }
    }
    /// The 2FA code's time step was already used; the next code will work.
    pub fn code_used(e: impl std::fmt::Display) -> Self {
        Self {
            code: -32003,
            message: format!("{e:#}"),
        }
    }
}

/// None once the other side has closed, so later requests fail instead of waiting forever.
type Pending = Arc<Mutex<Option<HashMap<u64, oneshot::Sender<Result<Value, RpcError>>>>>>;

/// Cheap to clone; every clone talks to the same peer.
#[derive(Clone)]
pub struct Peer {
    out: mpsc::UnboundedSender<Option<Value>>,
    pending: Pending,
    next_id: Arc<AtomicU64>,
}

impl Peer {
    /// Starts reader and writer tasks. Incoming requests and notifications arrive on the
    /// returned receiver, which closes when the other side closes its output.
    pub fn new<R, W>(reader: R, writer: W) -> (Self, mpsc::UnboundedReceiver<Incoming>)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out, mut out_rx) = mpsc::unbounded_channel::<Option<Value>>();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));

        tokio::spawn(async move {
            let mut writer = writer;
            // None means "close": dropping the writer closes the plugin's stdin.
            while let Some(Some(msg)) = out_rx.recv().await {
                let mut line = serde_json::to_vec(&msg).expect("Value serializes");
                line.push(b'\n');
                if writer.write_all(&line).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
            // Signal end-of-stream explicitly; dropping one half of a split stream does not.
            let _ = writer.shutdown().await;
        });

        let reader_pending = pending.clone();
        let reply_out = out.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(reader);
            let mut raw = Vec::new();
            loop {
                raw.clear();
                if !matches!(reader.read_until(b'\n', &mut raw).await, Ok(n) if n > 0) {
                    break;
                }
                // Invalid UTF-8 becomes a parse error for that line, not a dropped connection.
                let line = String::from_utf8_lossy(&raw);
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(mut msg) = serde_json::from_str::<Value>(&line) else {
                    let _ = reply_out.send(Some(error_reply(
                        Value::Null,
                        &RpcError {
                            code: -32700,
                            message: "parse error".into(),
                        },
                    )));
                    continue;
                };
                if let Some(method) = msg.get("method").and_then(Value::as_str) {
                    let incoming = Incoming {
                        id: msg.get("id").cloned(),
                        method: method.to_string(),
                        params: msg["params"].take(),
                    };
                    if in_tx.send(incoming).is_err() {
                        break;
                    }
                } else if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                    let waiter = reader_pending
                        .lock()
                        .unwrap()
                        .as_mut()
                        .and_then(|p| p.remove(&id));
                    let Some(waiter) = waiter else { continue };
                    let result = match msg.get("error") {
                        Some(e) => Err(RpcError {
                            code: e["code"].as_i64().unwrap_or(-32000),
                            message: e["message"].as_str().unwrap_or("unknown error").to_string(),
                        }),
                        None => Ok(msg["result"].take()),
                    };
                    let _ = waiter.send(result);
                }
            }
            // Other side is gone: fail every request still waiting.
            *reader_pending.lock().unwrap() = None;
        });

        (
            Self {
                out,
                pending,
                next_id: Arc::new(AtomicU64::new(1)),
            },
            in_rx,
        )
    }

    pub async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap()
            .as_mut()
            .ok_or_else(|| anyhow!("{method}: peer closed"))?
            .insert(id, tx);
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        let _cancel = CancelOnDrop(self, id);
        match rx.await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(anyhow!("{method} failed ({}): {}", e.code, e.message)),
            Err(_) => Err(anyhow!("{method}: peer closed")),
        }
    }

    pub fn notify(&self, method: &str, params: Value) -> Result<()> {
        self.send(json!({"jsonrpc": "2.0", "method": method, "params": params}))
    }

    pub fn respond(&self, id: Value, result: Result<Value, RpcError>) -> Result<()> {
        self.send(match result {
            Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            Err(e) => error_reply(id, &e),
        })
    }

    /// Closes our output; for a plugin this closes its stdin, which tells it to exit.
    pub fn close(&self) {
        let _ = self.out.send(None);
    }

    fn send(&self, msg: Value) -> Result<()> {
        self.out.send(Some(msg)).map_err(|_| anyhow!("peer closed"))
    }
}

/// If a request is dropped before its reply (a timeout, an interrupted turn), tells the peer with
/// MCP's `notifications/cancelled` so it can stop the work.
struct CancelOnDrop<'a>(&'a Peer, u64);

impl Drop for CancelOnDrop<'_> {
    fn drop(&mut self) {
        let mut pending = self.0.pending.lock().unwrap();
        if pending.as_mut().and_then(|p| p.remove(&self.1)).is_some() {
            drop(pending);
            let _ = self
                .0
                .notify("notifications/cancelled", json!({"requestId": self.1}));
        }
    }
}

fn error_reply(id: Value, e: &RpcError) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": e.code, "message": e.message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn requests_cross_in_both_directions() {
        let (a, b) = tokio::io::duplex(4096);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let (left, mut left_in) = Peer::new(ar, aw);
        let (right, mut right_in) = Peer::new(br, bw);

        // right answers "double", left answers "fail"
        let r = right.clone();
        tokio::spawn(async move {
            while let Some(m) = right_in.recv().await {
                let n = m.params["n"].as_i64().unwrap();
                r.respond(m.id.unwrap(), Ok(json!(n * 2))).unwrap();
            }
        });
        let l = left.clone();
        tokio::spawn(async move {
            while let Some(m) = left_in.recv().await {
                l.respond(m.id.unwrap(), Err(RpcError::not_found(&m.method)))
                    .unwrap();
            }
        });

        let (x, y) = tokio::join!(
            left.request("double", json!({"n": 2})),
            left.request("double", json!({"n": 5}))
        );
        assert_eq!((x.unwrap(), y.unwrap()), (json!(4), json!(10)));
        let err = right
            .request("nope", json!({}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("-32601"), "{err}");

        right.close();
        assert!(left.request("double", json!({"n": 1})).await.is_err());
    }

    #[tokio::test]
    async fn dropped_requests_are_cancelled() {
        let (a, b) = tokio::io::duplex(4096);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let (left, _left_in) = Peer::new(ar, aw);
        let (right, mut right_in) = Peer::new(br, bw);

        // Answered: no cancel follows (the next message is the cancel for the slow one).
        let fast = left.clone();
        let answered = tokio::spawn(async move { fast.request("fast", json!({})).await });
        let m = right_in.recv().await.unwrap();
        right.respond(m.id.unwrap(), Ok(json!(1))).unwrap();
        assert_eq!(answered.await.unwrap().unwrap(), json!(1));

        // Given up on: the other side hears which request to stop.
        let slow = left.clone();
        let task = tokio::spawn(async move { slow.request("slow", json!({})).await });
        let m = right_in.recv().await.unwrap();
        assert_eq!(m.method, "slow");
        task.abort();
        let cancel = right_in.recv().await.unwrap();
        assert_eq!(cancel.method, "notifications/cancelled");
        assert_eq!(cancel.params["requestId"], m.id.unwrap());
        assert!(cancel.id.is_none());
    }
}
