const SIGNED_OUT = "hermes:signed-out";

/** Tells the app the login is gone, so it shows the sign-in screen. */
export function signedOut() {
  window.dispatchEvent(new Event(SIGNED_OUT));
}

export function onSignedOut(listener: () => void) {
  window.addEventListener(SIGNED_OUT, listener);
  return () => window.removeEventListener(SIGNED_OUT, listener);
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
    throw new Error(body.error ?? res.statusText);
  }
  return body as T;
}

export function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}
