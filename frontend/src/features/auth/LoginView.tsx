import { useState, type FormEvent } from "react";
import { api, APIError } from "../../api/client";
import type { User } from "../../api/types";

interface LoginViewProps {
  onAuthenticated: (user: User, approvalOrigin: string) => void;
}

function b64urlToBytes(raw: string): Uint8Array {
  const padded = raw.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (raw.length % 4)) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function bytesToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function LoginView({ onAuthenticated }: LoginViewProps) {
  const [mode, setMode] = useState<"totp" | "passkey">("totp");
  const [username, setUsername] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleTotpSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.loginTotp(username.trim(), code.trim());
      const me = await api.me();
      onAuthenticated(me.user, me.broker_approval_origin);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  async function handlePasskeySubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (!navigator.credentials?.get) {
        throw new Error("WebAuthn Passkeys are not supported in this browser");
      }
      const opts = await api.webauthnBegin(username.trim());
      const cred = (await navigator.credentials.get({
        publicKey: {
          challenge: b64urlToBytes(opts.challenge) as BufferSource,
          rpId: opts.rpId,
          timeout: opts.timeout,
          allowCredentials: opts.allowCredentials.map((c) => ({
            type: "public-key",
            id: b64urlToBytes(c.id) as BufferSource,
          })),
          userVerification: "preferred",
        },
      })) as PublicKeyCredential | null;
      if (!cred) {
        throw new Error("Passkey authentication was cancelled");
      }
      const resp = cred.response as AuthenticatorAssertionResponse;
      await api.webauthnFinish(username.trim(), {
        id: cred.id,
        type: cred.type,
        response: {
          clientDataJSON: bytesToB64url(resp.clientDataJSON),
          authenticatorData: bytesToB64url(resp.authenticatorData),
          signature: bytesToB64url(resp.signature),
        },
      });
      const me = await api.me();
      onAuthenticated(me.user, me.broker_approval_origin);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey login failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-950 p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/90 p-7 shadow-2xl">
        <div className="mb-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
            Zero-Trust VPS Agent
          </div>
          <h1 className="mt-3 text-2xl font-semibold tracking-tight text-slate-50">Deified Hermes</h1>
          <p className="mt-1 text-sm text-slate-400">
            Authenticate with your enrolled Passkey or RFC 6238 TOTP authenticator.
          </p>
        </div>

        <div className="mb-5 grid grid-cols-2 gap-1 rounded-lg bg-slate-950 p-1 text-sm">
          <button
            type="button"
            onClick={() => setMode("totp")}
            className={`rounded-md py-1.5 font-medium transition ${
              mode === "totp" ? "bg-slate-800 text-emerald-300" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            TOTP Code
          </button>
          <button
            type="button"
            onClick={() => setMode("passkey")}
            className={`rounded-md py-1.5 font-medium transition ${
              mode === "passkey" ? "bg-slate-800 text-emerald-300" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            WebAuthn Passkey
          </button>
        </div>

        {error && (
          <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
            {error}
          </div>
        )}

        <form onSubmit={mode === "totp" ? handleTotpSubmit : handlePasskeySubmit} className="space-y-4">
          <div>
            <label htmlFor="login-username" className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Username
            </label>
            <input
              id="login-username"
              type="text"
              autoComplete="username"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="operator"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {mode === "totp" && (
            <div>
              <label htmlFor="login-totp" className="block text-xs font-medium uppercase tracking-wider text-slate-400">
                6-Digit TOTP Code
              </label>
              <input
                id="login-totp"
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                autoComplete="one-time-code"
                required
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="123456"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-base tracking-[0.25em] text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-lg bg-emerald-500 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            {busy ? "Verifying…" : mode === "totp" ? "Sign In with TOTP" : "Sign In with Passkey"}
          </button>
        </form>
      </div>
    </div>
  );
}
