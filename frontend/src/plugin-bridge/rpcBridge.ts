const BLOCKED_ACTION_PREFIXES = ["auth.", "approval.", "broker.", "vps.tier2", "admin.", "system."];

export interface PluginRPCRequest {
  type: "plugin.rpc.call";
  id: string;
  action: string;
  params?: Record<string, unknown>;
}

export interface PluginRPCResponse {
  type: "plugin.rpc.result";
  id: string;
  ok: boolean;
  result?: unknown;
  error?: string;
}

export function isActionAllowedByBridge(action: string, declaredActions?: readonly string[]): boolean {
  const trimmed = action.trim();
  if (!trimmed || trimmed.length > 128 || /[\s/\\]/.test(trimmed) || trimmed.includes("..")) {
    return false;
  }
  const lower = trimmed.toLowerCase();
  if (BLOCKED_ACTION_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    return false;
  }
  if (declaredActions && declaredActions.length > 0 && !declaredActions.includes(trimmed)) {
    return false;
  }
  return true;
}

export interface RPCBridgeOptions {
  pluginId: string;
  getExpectedSource: () => MessageEventSource | null;
  declaredActions?: readonly string[];
  maxCallsPerWindow?: number;
  windowMs?: number;
  dispatchRPC?: (pluginId: string, action: string, params: Record<string, unknown>) => Promise<unknown>;
}

async function defaultDispatchRPC(
  pluginId: string,
  action: string,
  params: Record<string, unknown>
): Promise<unknown> {
  const resp = await fetch(`/api/plugins/${encodeURIComponent(pluginId)}/rpc`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, params }),
  });
  if (!resp.ok) {
    throw new Error(`Plugin RPC rejected (HTTP ${resp.status})`);
  }
  const data = (await resp.json()) as { result?: unknown };
  return data.result;
}

export function createPluginRPCListener(options: RPCBridgeOptions): (event: MessageEvent) => void {
  const maxCalls = options.maxCallsPerWindow ?? 20;
  const windowMs = options.windowMs ?? 10_000;
  const dispatch = options.dispatchRPC ?? defaultDispatchRPC;
  const timestamps: number[] = [];

  return (event: MessageEvent) => {
    const expected = options.getExpectedSource();
    if (!expected || event.source !== expected) {
      return;
    }
    const raw = event.data as Partial<PluginRPCRequest> | null;
    if (!raw || typeof raw !== "object" || raw.type !== "plugin.rpc.call") {
      return;
    }
    if (typeof raw.id !== "string" || !raw.id || raw.id.length > 128 || typeof raw.action !== "string") {
      return;
    }

    const reply = (msg: PluginRPCResponse) => {
      if ("postMessage" in expected && typeof expected.postMessage === "function") {
        (expected as Window).postMessage(msg, "*");
      }
    };

    const now = Date.now();
    while (timestamps.length > 0 && timestamps[0] <= now - windowMs) {
      timestamps.shift();
    }
    if (timestamps.length >= maxCalls) {
      reply({ type: "plugin.rpc.result", id: raw.id, ok: false, error: "RPC rate limit exceeded" });
      return;
    }
    timestamps.push(now);

    if (!isActionAllowedByBridge(raw.action, options.declaredActions)) {
      reply({ type: "plugin.rpc.result", id: raw.id, ok: false, error: "Action blocked by plugin bridge" });
      return;
    }

    const params = raw.params && typeof raw.params === "object" && !Array.isArray(raw.params) ? raw.params : {};
    void dispatch(options.pluginId, raw.action.trim(), params)
      .then((result) => reply({ type: "plugin.rpc.result", id: raw.id as string, ok: true, result }))
      .catch((err: unknown) =>
        reply({
          type: "plugin.rpc.result",
          id: raw.id as string,
          ok: false,
          error: err instanceof Error ? err.message : "Plugin RPC failed",
        })
      );
  };
}
