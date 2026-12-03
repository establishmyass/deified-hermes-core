import { useCallback, useEffect, useState } from "react";
import { Account, CodeField } from "./Account";
import { CODE_REQUIRED, CODE_USED, CallError, call, message, onSignedOut, useAction } from "./api";
import { Chat } from "./Chat";

type Status = {
  needsSetup: boolean;
  needsSetupCode: boolean;
  totpEnabled: boolean;
  authenticated: boolean;
  /** Set while authenticated. */
  username: string | null;
};
type Session = { sessionId: string; createdAt: number };

// shortcut: one fixed workspace; switch to the configured workspaces once the core lists them
const WORKSPACE = "default";

export function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState("");
  const refresh = useCallback(() => {
    call<Status>("identity.status").then(setStatus, (e) => setError(message(e)));
  }, []);
  useEffect(() => {
    refresh();
    return onSignedOut(refresh);
  }, [refresh]);

  if (!status) {
    return (
      <main className="center">
        <h1>Deified Hermes</h1>
        <p role={error ? "alert" : "status"}>{error || "Connecting…"}</p>
      </main>
    );
  }
  if (status.authenticated) {
    return (
      <Workspace username={status.username ?? ""} totpEnabled={status.totpEnabled} onChange={refresh} />
    );
  }
  return status.needsSetup ? (
    <Setup needsCode={status.needsSetupCode} onDone={refresh} />
  ) : (
    <SignIn totpEnabled={status.totpEnabled} onDone={refresh} />
  );
}

function UsernameField(props: { value: string; onChange: (username: string) => void }) {
  return (
    <>
      <label htmlFor="username">Username</label>
      <input
        id="username"
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={64}
        required
        autoFocus
      />
    </>
  );
}

function Setup({ needsCode, onDone }: { needsCode: boolean; onDone: () => void }) {
  const [code, setCode] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const form = useAction(async () => {
    if (password !== confirm) throw new Error("the passwords don't match");
    // An empty setupCode, as when the field isn't shown, is ignored unless the core needs one.
    await call("identity.setup", { setupCode: code, username, password });
    onDone();
  });

  return (
    <main className="center">
      <h1>Deified Hermes</h1>
      <form className="signin" onSubmit={form.run}>
        <p>Create the account you will sign in with.</p>
        <UsernameField value={username} onChange={setUsername} />
        {needsCode && (
          <>
            <label htmlFor="setup-code">Setup code</label>
            <input
              id="setup-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              required
              aria-describedby="setup-code-hint"
            />
            <p id="setup-code-hint" className="hint">
              hermesd printed it when it started. Other machines can reach this page, so it proves the
              account is yours.
            </p>
          </>
        )}
        <label htmlFor="new-password">Password</label>
        <input
          id="new-password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          minLength={12}
          required
          aria-describedby="password-rule"
        />
        <p id="password-rule" className="hint">
          At least 12 characters.
        </p>
        <label htmlFor="confirm-password">Confirm password</label>
        <input
          id="confirm-password"
          type="password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
          required
        />
        <button type="submit" disabled={form.busy}>
          Create account
        </button>
        {form.error && <p role="alert">{form.error}</p>}
      </form>
    </main>
  );
}

function SignIn({ totpEnabled, onDone }: { totpEnabled: boolean; onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  // 2FA was turned on after this page asked; the core asks for the code instead.
  const [asked, setAsked] = useState(false);
  const needsCode = totpEnabled || asked;
  const form = useAction(async () => {
    try {
      await call("identity.login", needsCode ? { username, password, totp: code } : { username, password });
      onDone();
    } catch (err) {
      if (err instanceof CallError && err.code === CODE_REQUIRED) setAsked(true);
      throw err;
    }
  });
  const codeError = form.code === CODE_USED ? form.error : "";

  return (
    <main className="center">
      <h1>Deified Hermes</h1>
      <form className="signin" onSubmit={form.run}>
        <UsernameField value={username} onChange={setUsername} />
        <label htmlFor="password">Password</label>
        <input
          id="password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          required
        />
        {needsCode && (
          <CodeField id="totp" value={code} onChange={setCode} autoFocus={asked} error={codeError} />
        )}
        <button type="submit" disabled={form.busy}>
          Sign in
        </button>
        {form.error && !codeError && <p role="alert">{form.error}</p>}
      </form>
    </main>
  );
}

function Workspace(props: { username: string; totpEnabled: boolean; onChange: () => void }) {
  const { totpEnabled, onChange } = props;
  const [sessions, setSessions] = useState<Session[]>([]);
  const [current, setCurrent] = useState<string | null>(null);
  const [account, setAccount] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    call<{ sessions: Session[] }>("session.list", { workspaceId: WORKSPACE }).then((r) => {
      setSessions(r.sessions);
      setCurrent((c) => c ?? r.sessions[0]?.sessionId ?? null);
    }, (e) => setError(message(e)));
  }, []);

  function open(sessionId: string) {
    setCurrent(sessionId);
    setAccount(false);
  }

  async function newSession() {
    try {
      const { sessionId } = await call<{ sessionId: string }>("session.create", {
        workspaceId: WORKSPACE,
      });
      setSessions((s) => [{ sessionId, createdAt: Date.now() }, ...s]);
      open(sessionId);
    } catch (e) {
      setError(message(e));
    }
  }

  async function logOut() {
    await call("identity.logout").catch(() => {});
    onChange();
  }

  return (
    <div className="layout">
      <header>
        <h1>Deified Hermes</h1>
        <div>
          <button type="button" aria-pressed={account} onClick={() => setAccount((a) => !a)}>
            Account
          </button>{" "}
          <button type="button" onClick={logOut}>
            Log out
          </button>
        </div>
      </header>
      <nav aria-label="Sessions">
        <button type="button" onClick={newSession}>
          New session
        </button>
        <ul>
          {sessions.map((s) => (
            <li key={s.sessionId}>
              <button
                type="button"
                aria-current={s.sessionId === current ? "page" : undefined}
                onClick={() => open(s.sessionId)}
              >
                {new Date(s.createdAt).toLocaleString()}
              </button>
            </li>
          ))}
        </ul>
        {error && <p role="alert">{error}</p>}
      </nav>
      {account ? (
        <Account username={props.username} totpEnabled={totpEnabled} onChange={onChange} />
      ) : current ? (
        <Chat key={current} sessionId={current} />
      ) : (
        <main className="center">
          <p>Start a new session.</p>
        </main>
      )}
    </div>
  );
}
