//! Append-only event log, sessions, and the owner's account, 2FA secret and logins, in SQLite.
//! The log is the source of truth for history.

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    turn_id    TEXT NOT NULL,
    type       TEXT NOT NULL,
    data       TEXT NOT NULL,
    at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_by_session ON events(session_id, seq);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TABLE IF NOT EXISTS owner (
    id            INTEGER PRIMARY KEY CHECK (id = 1),  -- V1 has one owner
    username      TEXT NOT NULL,                       -- as typed at setup; matched ignoring case
    password_hash TEXT NOT NULL,                       -- argon2id, as a PHC string
    totp_secret   BLOB,                                -- NULL while 2FA is off
    totp_step     INTEGER NOT NULL DEFAULT 0           -- the last 30 s step whose code was accepted
);
CREATE TABLE IF NOT EXISTS logins (
    token_hash BLOB PRIMARY KEY,  -- SHA-256 of the token; the token itself is never stored
    user_id    TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
";

/// One entry of the log. `seq` is None for transient events (deltas) that are streamed but never stored.
#[derive(Debug, Clone)]
pub struct Event {
    pub seq: Option<i64>,
    pub session_id: String,
    pub turn_id: String,
    pub kind: String,
    pub data: Value,
    pub at: i64,
}

impl Event {
    /// The `event` notification params from docs/PROTOCOL.md.
    pub fn to_wire(&self) -> Value {
        json!({"sessionId": self.session_id, "seq": self.seq, "turnId": self.turn_id,
               "type": self.kind, "data": self.data, "at": self.at})
    }
}

pub struct Store {
    // shortcut: one connection behind a mutex, called from async code; fine for one user, move to a pool or spawn_blocking when load grows
    db: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(db: Connection) -> Result<Self> {
        db.execute_batch(SCHEMA)?;
        // An owner from before usernames (79f7761) signs in as "owner".
        let named: bool = db.query_row(
            "SELECT count(*) FROM pragma_table_info('owner') WHERE name = 'username'",
            [],
            |r| r.get(0),
        )?;
        if !named {
            db.execute(
                "ALTER TABLE owner ADD COLUMN username TEXT NOT NULL DEFAULT 'owner'",
                [],
            )?;
        }
        // No turn runs before the store opens, so a turn the log shows unended belonged to a
        // hermesd that stopped mid-turn. Ending it lets the session take new turns; a second open adds nothing.
        db.execute(
            "INSERT INTO events (session_id, turn_id, type, data, at)
             SELECT session_id, turn_id, 'turn.interrupted', '{}', ?1 FROM events started
             WHERE type = 'turn.started' AND NOT EXISTS (
                 SELECT 1 FROM events e
                 WHERE e.session_id = started.session_id AND e.turn_id = started.turn_id
                   AND e.type IN ('turn.completed', 'turn.failed', 'turn.interrupted'))
             ORDER BY seq",
            [now_ms()],
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn create_session(&self, user_id: &str, workspace_id: &str) -> Result<String> {
        let id = new_id();
        self.db.lock().unwrap().execute(
            "INSERT INTO sessions (id, user_id, workspace_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, user_id, workspace_id, now_ms()],
        )?;
        Ok(id)
    }

    pub fn list_sessions(&self, user_id: &str, workspace_id: &str) -> Result<Vec<Value>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id, created_at FROM sessions WHERE user_id = ?1 AND workspace_id = ?2 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![user_id, workspace_id], |r| {
            Ok(json!({"sessionId": r.get::<_, String>(0)?, "createdAt": r.get::<_, i64>(1)?}))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Fails unless the session exists and belongs to `user_id`.
    pub fn check_session(&self, user_id: &str, session_id: &str) -> Result<()> {
        let owner: Option<String> = self
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT user_id FROM sessions WHERE id = ?1",
                [session_id],
                |r| r.get(0),
            )
            .optional()?;
        match owner {
            Some(o) if o == user_id => Ok(()),
            _ => bail!("no such session"),
        }
    }

    /// Stores the event and returns it with its `seq`.
    pub fn append(
        &self,
        session_id: &str,
        turn_id: &str,
        kind: &str,
        data: Value,
    ) -> Result<Event> {
        let at = now_ms();
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO events (session_id, turn_id, type, data, at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![session_id, turn_id, kind, data.to_string(), at],
        )?;
        Ok(Event {
            seq: Some(db.last_insert_rowid()),
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            kind: kind.into(),
            data,
            at,
        })
    }

    /// Highest stored seq in the session, 0 if none.
    pub fn last_seq(&self, session_id: &str) -> Result<i64> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM events WHERE session_id = ?1",
            [session_id],
            |r| r.get(0),
        )?)
    }

    pub fn events_after(&self, session_id: &str, after_seq: i64) -> Result<Vec<Event>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT seq, turn_id, type, data, at FROM events WHERE session_id = ?1 AND seq > ?2 ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![session_id, after_seq], |r| {
            let data: String = r.get(3)?;
            Ok(Event {
                seq: Some(r.get(0)?),
                session_id: session_id.into(),
                turn_id: r.get(1)?,
                kind: r.get(2)?,
                data: serde_json::from_str(&data).unwrap_or(Value::Null),
                at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// The owner's account and 2FA state.
pub struct Owner {
    pub username: String,
    pub password_hash: String,
    pub totp_secret: Option<Vec<u8>>,
    /// The last TOTP time step whose code was accepted.
    pub totp_step: i64,
}

/// The owner and logins. The logic lives in `identity.rs`.
impl Store {
    /// None until the owner sets a password.
    pub fn owner(&self) -> Result<Option<Owner>> {
        let db = self.db.lock().unwrap();
        Ok(db
            .query_row(
                "SELECT username, password_hash, totp_secret, totp_step FROM owner WHERE id = 1",
                [],
                |r| {
                    Ok(Owner {
                        username: r.get(0)?,
                        password_hash: r.get(1)?,
                        totp_secret: r.get(2)?,
                        totp_step: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Fails if the owner exists already.
    pub fn create_owner(&self, username: &str, password_hash: &str) -> Result<()> {
        self.db.lock().unwrap().execute(
            "INSERT INTO owner (id, username, password_hash) VALUES (1, ?1, ?2)",
            [username, password_hash],
        )?;
        Ok(())
    }

    /// Turns 2FA on with `secret`, or off with None.
    pub fn set_totp_secret(&self, secret: Option<&[u8]>) -> Result<()> {
        self.db
            .lock()
            .unwrap()
            // Turning 2FA off resets the replay guard, so the next key's first code isn't refused
            // as already used. Turning it on keeps the step the confirming code just spent.
            .execute(
                "UPDATE owner SET totp_secret = ?1,
                     totp_step = CASE WHEN ?1 IS NULL THEN 0 ELSE totp_step END
                 WHERE id = 1",
                [secret],
            )?;
        Ok(())
    }

    /// Spends the code of TOTP time step `step`. False if it, or a later step's code, was spent already.
    pub fn use_totp_step(&self, step: i64) -> Result<bool> {
        let changed = self.db.lock().unwrap().execute(
            "UPDATE owner SET totp_step = ?1 WHERE id = 1 AND totp_step < ?1",
            [step],
        )?;
        Ok(changed == 1)
    }

    /// Records a login and drops expired ones.
    pub fn add_login(&self, token_hash: &[u8], user_id: &str, expires_at: i64) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM logins WHERE expires_at <= ?1", [now_ms()])?;
        db.execute(
            "INSERT INTO logins (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
            params![token_hash, user_id, expires_at],
        )?;
        Ok(())
    }

    /// The user and expiry of a login that has not expired.
    pub fn login_user(&self, token_hash: &[u8]) -> Result<Option<(String, i64)>> {
        let db = self.db.lock().unwrap();
        Ok(db
            .query_row(
                "SELECT user_id, expires_at FROM logins WHERE token_hash = ?1 AND expires_at > ?2",
                params![token_hash, now_ms()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn remove_login(&self, token_hash: &[u8]) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM logins WHERE token_hash = ?1", [token_hash])?;
        Ok(())
    }

    /// Removes every login but the one whose token hash is `except`, if given.
    pub fn remove_logins(&self, except: Option<&[u8]>) -> Result<()> {
        self.db
            .lock()
            .unwrap()
            .execute("DELETE FROM logins WHERE token_hash IS NOT ?1", [except])?;
        Ok(())
    }
}

pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_is_append_only_and_scoped() {
        let s = Store::open_in_memory().unwrap();
        let a = s.create_session("owner", "ws1").unwrap();
        let b = s.create_session("owner", "ws1").unwrap();
        let e1 = s
            .append(&a, "t1", "turn.started", json!({"input": {"text": "hi"}}))
            .unwrap();
        s.append(&b, "t2", "turn.started", json!({})).unwrap();
        let e3 = s.append(&a, "t1", "turn.completed", json!({})).unwrap();

        let all: Vec<_> = s
            .events_after(&a, 0)
            .unwrap()
            .into_iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(all, vec![e1.seq, e3.seq]);
        assert_eq!(s.events_after(&a, e1.seq.unwrap()).unwrap().len(), 1);
        assert_eq!(
            s.events_after(&a, 0).unwrap()[0].data["input"]["text"],
            "hi"
        );

        assert!(s.check_session("owner", &a).is_ok());
        assert!(s.check_session("intruder", &a).is_err());
        assert!(s.check_session("owner", "missing").is_err());
        assert_eq!(s.list_sessions("owner", "ws1").unwrap().len(), 2);

        let db = s.db.lock().unwrap();
        assert!(db.execute("UPDATE events SET data = '{}'", []).is_err());
        assert!(db.execute("DELETE FROM events", []).is_err());
        assert!(db.execute("INSERT INTO events (session_id, turn_id, type, data, at) VALUES ('nope', 't', 'x', '{}', 0)", []).is_err());
    }

    #[test]
    fn reopening_ends_turns_a_stopped_hermesd_left_running() {
        let path = std::env::temp_dir().join(format!("hermes-store-{}.db", std::process::id()));
        let types = |s: &Store, session: &str| -> Vec<(String, String)> {
            s.events_after(session, 0)
                .unwrap()
                .into_iter()
                .map(|e| (e.turn_id, e.kind))
                .collect()
        };
        let pair = |t: &str, k: &str| (t.to_string(), k.to_string());
        let (a, b) = {
            let s = Store::open(&path).unwrap();
            let a = s.create_session("owner", "ws").unwrap();
            let b = s.create_session("owner", "ws").unwrap();
            for (session, turn, kind) in [
                (&a, "done", "turn.started"),
                (&a, "done", "turn.completed"),
                (&a, "failed", "turn.started"),
                (&a, "failed", "turn.failed"),
                (&a, "stopped", "turn.started"),
                (&a, "stopped", "turn.interrupted"),
                (&a, "cut", "turn.started"),
                (&a, "cut", "message.completed"),
                (&b, "cut2", "turn.started"),
            ] {
                s.append(session, turn, kind, json!({})).unwrap();
            }
            (a, b)
        };
        // hermesd stopped mid-turn; the next start finds "cut" and "cut2" with no end.
        for _ in 0..2 {
            let s = Store::open(&path).unwrap();
            assert_eq!(
                types(&s, &a)[6..],
                [
                    pair("cut", "turn.started"),
                    pair("cut", "message.completed"),
                    pair("cut", "turn.interrupted"),
                ]
            );
            assert_eq!(
                types(&s, &b),
                [
                    pair("cut2", "turn.started"),
                    pair("cut2", "turn.interrupted")
                ]
            );
        }
        for f in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{f}", path.display()));
        }
    }

    #[test]
    fn an_owner_from_before_usernames_is_named_owner() {
        // The owner table as 79f7761 created it.
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE owner (id INTEGER PRIMARY KEY CHECK (id = 1), password_hash TEXT NOT NULL,
                 totp_secret BLOB, totp_step INTEGER NOT NULL DEFAULT 0);
             INSERT INTO owner (id, password_hash, totp_step) VALUES (1, 'hash', 7);",
        )
        .unwrap();
        let s = Store::init(db).unwrap();
        let owner = s.owner().unwrap().unwrap();
        assert_eq!(
            (
                owner.username.as_str(),
                owner.password_hash.as_str(),
                owner.totp_step
            ),
            ("owner", "hash", 7)
        );
    }
}
