import { useEffect, useMemo, useRef } from "react";
import { createPluginRPCListener } from "./rpcBridge";

const IFRAME_CSP =
  "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src data: blob:; connect-src 'none'";

interface SandboxedIframeHostProps {
  pluginId: string;
  title: string;
  htmlBody: string;
  declaredActions?: readonly string[];
  heightPx?: number;
  dispatchRPC?: (pluginId: string, action: string, params: Record<string, unknown>) => Promise<unknown>;
}

/**
 * Renders untrusted plugin mini-apps inside an opaque-origin sandbox="allow-scripts" iframe
 * with zero access to parent DOM, cookies, localStorage, top navigation, popups, or /api/*.
 */
export function SandboxedIframeHost({
  pluginId,
  title,
  htmlBody,
  declaredActions,
  heightPx = 320,
  dispatchRPC,
}: SandboxedIframeHostProps) {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);

  const srcDoc = useMemo(
    () =>
      `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${IFRAME_CSP}"><style>body{margin:0;padding:12px;background:#090d16;color:#e2e8f0;font-family:system-ui,sans-serif;}</style></head><body>${htmlBody}</body></html>`,
    [htmlBody]
  );

  useEffect(() => {
    const listener = createPluginRPCListener({
      pluginId,
      getExpectedSource: () => iframeRef.current?.contentWindow ?? null,
      declaredActions,
      dispatchRPC,
    });
    window.addEventListener("message", listener);
    return () => window.removeEventListener("message", listener);
  }, [pluginId, declaredActions, dispatchRPC]);

  return (
    <iframe
      ref={iframeRef}
      title={title}
      sandbox="allow-scripts"
      referrerPolicy="no-referrer"
      srcDoc={srcDoc}
      style={{ height: `${heightPx}px` }}
      className="w-full rounded-xl border border-slate-800 bg-slate-950"
    />
  );
}
