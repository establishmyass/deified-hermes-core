import { type FormEvent, useCallback, useEffect, useState } from "react";
import { call, message, onSignedOut } from "./api";
import { Chat } from "./Chat";

type Status = { registered: boolean; authenticated: boolean };
type Ceremony<Options> = { ceremonyId: string; options: { publicKey: Options } };
type Session = { sessionId: string; createdAt: number };

// shortcut: one fixed workspace; switch to the configured workspaces once the core lists them
const WORKSPACE = "default";

async function createPasskey(setupCode: string) {
  const { ceremonyId, options } = await call<Ceremony<PublicKeyCredentialCreationOptionsJSON>>(
    "identity.register.begin",
    { setupCode },
  );
  const credential = (await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey),
  })) as PublicKeyCredential;
  await call("identity.register.finish", { ceremonyId, credential: credential.toJSON() });
}

async function signInWithPasskey() {
  const { ceremonyId, options } = await call<Ceremony<PublicKeyCredentialRequestOptionsJSON>>(
    "identity.login.begin",
  );
  const credential = (await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey),
  })) as PublicKeyCredential;
  await call("identity.login.finish", { ceremonyId, credential: credential.toJSON() });
}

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
  if (!status.authenticated) return <SignIn registered={status.registered} onDone={refresh} />;
  return <Workspace onLogOut={refresh} />;
}

function SignIn({ registered, onDone }: { registered: boolean; onDone: () => void }) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await (registered ? signInWithPasskey() : createPasskey(code));
      onDone();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="center">
      <h1>Deified Hermes</h1>
      <form className="signin" onSubmit={submit}>
        {registered ? (
          <p>Sign in with your passkey.</p>
        ) : (
          <>
            <p>
              No passkey is registered yet. Enter the setup code that hermesd printed when it
              started, then create your passkey.
            </p>
            <label htmlFor="setup-code">Setup code</label>
            <input
              id="setup-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              spellCheck={false}
              required
              autoFocus
            />
          </>
        )}
        <button type="submit" disabled={busy}>
          {registered ? "Sign in with passkey" : "Create passkey"}
        </button>
        {error && <p role="alert">{error}</p>}
      </form>
    </main>
  );
}

function Workspace({ onLogOut }: { onLogOut: () => void }) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [current, setCurrent] = useState<string | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    call<{ sessions: Session[] }>("session.list", { workspaceId: WORKSPACE }).then((r) => {
      setSessions(r.sessions);
      setCurrent((c) => c ?? r.sessions[0]?.sessionId ?? null);
    }, (e) => setError(message(e)));
  }, []);

  async function newSession() {
    try {
      const { sessionId } = await call<{ sessionId: string }>("session.create", {
        workspaceId: WORKSPACE,
      });
      setSessions((s) => [{ sessionId, createdAt: Date.now() }, ...s]);
      setCurrent(sessionId);
    } catch (e) {
      setError(message(e));
    }
  }

  async function logOut() {
    await call("identity.logout").catch(() => {});
    onLogOut();
  }

  return (
    <div className="layout">
      <header>
        <h1>Deified Hermes</h1>
        <button type="button" onClick={logOut}>
          Log out
        </button>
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
                onClick={() => setCurrent(s.sessionId)}
              >
                {new Date(s.createdAt).toLocaleString()}
              </button>
            </li>
          ))}
        </ul>
        {error && <p role="alert">{error}</p>}
      </nav>
      {current ? (
        <Chat key={current} sessionId={current} />
      ) : (
        <main className="center">
          <p>Start a new session.</p>
        </main>
      )}
    </div>
  );
}
