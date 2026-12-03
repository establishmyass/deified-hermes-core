import { useState } from "react";

const SIGNED_OUT = "hermes:signed-out";

/** The core's error code for a login that needs a 2FA code (docs/PROTOCOL.md). */
export const CODE_REQUIRED = -32002;

/** Tells the app the login is gone, so it shows the sign-in screen. */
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
    if (res.status === 401 && !method.startsWith("identity.")) signedOut();
    throw new CallError(body.error ?? res.statusText, body.code);
  }
  return body as T;
}

export function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

/** Runs `action` from a form or button: one run at a time, its failure kept to show. */
export function useAction(action: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run(e: { preventDefault(): void }) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, run };
}
