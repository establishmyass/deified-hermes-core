import qrcode from "qrcode-generator";
import { useState } from "react";
import { call, useAction } from "./api";

/** The owner's name, unseen; it lets password managers file the password under it. */
export function OwnerName() {
  return <input type="text" name="username" autoComplete="username" value="owner" readOnly hidden />;
}

export function CodeField(props: {
  id: string;
  value: string;
  onChange: (code: string) => void;
  autoFocus?: boolean;
}) {
  return (
    <>
      <label htmlFor={props.id}>Authenticator code</label>
      <input
        id={props.id}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        autoComplete="one-time-code"
        inputMode="numeric"
        pattern="[0-9]{6}"
        title="6 digits"
        maxLength={6}
        required
        autoFocus={props.autoFocus}
      />
    </>
  );
}

/** `text` as a QR code, drawn in SVG: the page's CSP allows no data: images. */
function QrCode({ text }: { text: string }) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  let d = "";
  for (let row = 0; row < n; row++) {
    for (let col = 0; col < n; col++) if (qr.isDark(row, col)) d += `M${col} ${row}h1v1h-1z`;
  }
  // A light border four modules wide, in dark mode too: scanners need it.
  return (
    <svg
      className="qr"
      viewBox={`-4 -4 ${n + 8} ${n + 8}`}
      shapeRendering="crispEdges"
      role="img"
      aria-label="QR code for your authenticator app"
    >
      <rect x={-4} y={-4} width={n + 8} height={n + 8} fill="white" />
      <path d={d} fill="black" />
    </svg>
  );
}

/** Two-factor authentication: turning it on with an authenticator app, and off again. */
export function Account({ totpEnabled, onChange }: { totpEnabled: boolean; onChange: () => void }) {
  const [pending, setPending] = useState<{ secret: string; uri: string } | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [done, setDone] = useState("");
  const begin = useAction(async () => {
    setDone("");
    setPending(await call("identity.totp.begin"));
  });
  const confirm = useAction(async () => {
    await call(totpEnabled ? "identity.totp.disable" : "identity.totp.enable", { password, code });
    setPending(null);
    setPassword("");
    setCode("");
    setDone(totpEnabled ? "2FA is off." : "2FA is on.");
    onChange();
  });

  const confirmForm = (
    <form className="signin" onSubmit={confirm.run}>
      <label htmlFor="account-password">Password</label>
      <input
        id="account-password"
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        autoComplete="current-password"
        required
      />
      <CodeField id="account-code" value={code} onChange={setCode} />
      <button type="submit" disabled={confirm.busy}>
        {totpEnabled ? "Turn off 2FA" : "Turn on 2FA"}
      </button>
    </form>
  );

  return (
    <main className="account">
      <h2>Two-factor authentication</h2>
      {totpEnabled ? (
        <>
          <p>On. Signing in needs your password and a code from your authenticator app.</p>
          <p>To turn it off, confirm with your password and a current code.</p>
          {confirmForm}
        </>
      ) : pending ? (
        <>
          <p>Scan this QR code with an authenticator app, such as Google Authenticator.</p>
          <QrCode text={pending.uri} />
          <div className="signin">
            <label htmlFor="totp-key">Or type in this key</label>
            <input id="totp-key" className="key" value={pending.secret} readOnly spellCheck={false} />
          </div>
          <p>Then confirm with your password and the code the app shows.</p>
          {confirmForm}
        </>
      ) : (
        <>
          <p>Off. Signing in needs only your password.</p>
          <button type="button" onClick={begin.run} disabled={begin.busy}>
            Set up 2FA
          </button>
        </>
      )}
      <p role="status">{done}</p>
      {(begin.error || confirm.error) && <p role="alert">{begin.error || confirm.error}</p>}
    </main>
  );
}
