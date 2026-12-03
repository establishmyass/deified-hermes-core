import { useEffect, useState } from "react";

const SIGNED_OUT = "hermes:signed-out";

/** The core's error code for a login that needs a 2FA code (docs/PROTOCOL.md). */
export const CODE_REQUIRED = -32002;
/** The core's error code for a 2FA code whose time step was already used. */
export const CODE_USED = -32003;

/** Tells the app the login may be gone, so it checks and shows the sign-in screen if it is. */
export function signedOut() {
  window.dispatchEvent(new Event(SIGNED_OUT));
}

export function onSignedOut(listener: () => void) {
  window.addEventListener(SIGNED_OUT, listener);
  return () => window.removeEventListener(SIGNED_OUT, listener);
}

/** A failed call, with the core's JSON-RPC error code when the core answered. */
export class CallError extends Error {
  code: number | undefined;
  constructor(text: string, code: number | undefined) {
    super(text);
    this.code = code;
  }
}

/** Calls a core method through hermes-web. The login token rides in an HttpOnly cookie, out of JavaScript's reach. */
export async function call<T>(method: string, params: object = {}): Promise<T> {
  const res = await fetch(`/api/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    // A 401 from signing in or setting up is a wrong credential, on the sign-in screen already.
    if (res.status === 401 && method !== "identity.login" && method !== "identity.setup") signedOut();
    throw new CallError(body.error ?? res.statusText, body.code);
  }
  return body as T;
}

export function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

/** Runs `action` from a form or button: one run at a time, its failure kept to show, with the
 * core's error code. After too many failed attempts, the error counts down the seconds to wait. */
export function useAction(action: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [code, setCode] = useState<number>();
  const [wait, setWait] = useState(0);
  useEffect(() => {
    if (wait <= 0) return;
    const tick = window.setTimeout(() => {
      setWait(wait - 1);
      if (wait === 1) setError("");
    }, 1000);
    return () => window.clearTimeout(tick);
  }, [wait]);
  async function run(e: { preventDefault(): void }) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setCode(undefined);
    setWait(0);
    try {
      await action();
    } catch (err) {
      setError(message(err));
      setCode(err instanceof CallError ? err.code : undefined);
      // shortcut: the seconds come from the core's message ("…; wait N s", docs/PROTOCOL.md); send
      // them as error data instead if another client needs them or the wording changes
      setWait(Number(/; wait (\d+) s$/.exec(message(err))?.[1] ?? 0));
    } finally {
      setBusy(false);
    }
  }
  const shown = wait > 0 ? `too many failed attempts; try again in ${wait} s` : error;
  return { busy, error: shown, code, run };
}
