import type { MountedPlugin, StagedPlugin } from "../features/plugins/PluginsView";
import type {
  AuditEvent,
  BundledPluginItem,
  ChatMessage,
  FailoverGroup,
  PluginSecretItem,
  ProviderEndpoint,
  Session,
  UsageItem,
  User,
  VPSStatus,
  WireStyle,
  Workspace,
  WorkspaceFile,
  WorkspaceKind,
  WorkspaceMember,
  WorkspaceRole,
} from "./types";

export class APIError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !(init.body instanceof Blob) && !(init.body instanceof ArrayBuffer) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: "include",
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const data = (await resp.json()) as { detail?: string };
      if (data?.detail) detail = data.detail;
    } catch {
      // keep status message
    }
    throw new APIError(resp.status, detail);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export const api = {
  // Auth
  me: () => request<{ user: User; broker_approval_origin: string }>("/api/auth/me"),
  loginTotp: (username: string, code: string) =>
    request<{ user: User }>("/api/auth/totp/verify", {
      method: "POST",
      body: JSON.stringify({ username, code }),
    }),
  webauthnBegin: (username: string) =>
    request<{
      challenge: string;
      rpId: string;
      timeout: number;
      allowCredentials: Array<{ type: "public-key"; id: string }>;
    }>("/api/auth/webauthn/begin", {
      method: "POST",
      body: JSON.stringify({ username }),
    }),
  webauthnFinish: (username: string, assertion: Record<string, unknown>) =>
    request<{ user: User }>("/api/auth/webauthn/finish", {
      method: "POST",
      body: JSON.stringify({ username, assertion }),
    }),
  logout: () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),

  // Workspaces & Sessions
  listWorkspaces: () => request<{ workspaces: Workspace[] }>("/api/workspaces"),
  createWorkspace: (payload: {
    slug: string;
    name: string;
    kind: WorkspaceKind;
    default_model_group?: string;
    metadata?: Record<string, unknown>;
  }) => request<{ workspace: Workspace }>("/api/workspaces", { method: "POST", body: JSON.stringify(payload) }),
  updateWorkspace: (
    workspaceId: string,
    payload: { name?: string; default_model_group?: string; metadata?: Record<string, unknown> }
  ) =>
    request<{ workspace: Workspace }>(`/api/workspaces/${encodeURIComponent(workspaceId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  wipeWorkspace: (workspaceId: string) =>
    request<{ wiped: boolean }>(`/api/workspaces/${encodeURIComponent(workspaceId)}?wipe=true`, {
      method: "DELETE",
    }),
  listMembers: (workspaceId: string) =>
    request<{ members: WorkspaceMember[] }>(`/api/workspaces/${encodeURIComponent(workspaceId)}/members`),
  addMember: (workspaceId: string, user_id: string, workspace_role: WorkspaceRole) =>
    request<{ member: WorkspaceMember }>(`/api/workspaces/${encodeURIComponent(workspaceId)}/members`, {
      method: "POST",
      body: JSON.stringify({ user_id, workspace_role }),
    }),
  listSessions: (workspaceId: string) =>
    request<{ sessions: Session[] }>(`/api/workspaces/${encodeURIComponent(workspaceId)}/sessions`),
  createSession: (
    workspaceId: string,
    payload: { title: string; mode: "solo" | "team_room"; trigger_mode: "always" | "mention" }
  ) =>
    request<{ session: Session }>(`/api/workspaces/${encodeURIComponent(workspaceId)}/sessions`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listMessages: (workspaceId: string, sessionId: string) =>
    request<{ messages: ChatMessage[] }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/sessions/${encodeURIComponent(sessionId)}/messages?newest=true`
    ),
  mintWsTicket: (workspace_id: string, session_id: string) =>
    request<{ ticket: string; expires_at: number; ttl_sec: number }>("/api/ws/ticket", {
      method: "POST",
      body: JSON.stringify({ workspace_id, session_id }),
    }),

  // Files & Export
  listFiles: (workspaceId: string) =>
    request<{ files: WorkspaceFile[] }>(`/api/workspaces/${encodeURIComponent(workspaceId)}/files`),
  uploadFile: (workspaceId: string, relPath: string, data: Blob) =>
    request<{ path: string; size: number }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/files?path=${encodeURIComponent(relPath)}`,
      { method: "POST", body: data, headers: { "Content-Type": "application/octet-stream" } }
    ),
  mintDownloadTicket: (workspaceId: string, path: string) =>
    request<{ ticket: string; download_url: string }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/files/download-ticket`,
      { method: "POST", body: JSON.stringify({ path }) }
    ),
  exportWorkspaceBlob: async (workspaceId: string): Promise<Blob> => {
    const resp = await fetch(`/api/workspaces/${encodeURIComponent(workspaceId)}/export`, {
      method: "POST",
      credentials: "include",
    });
    if (!resp.ok) throw new APIError(resp.status, "Export failed");
    return await resp.blob();
  },

  // Audio Relay
  transcribeAudio: (audio: Blob, mimeType: string) =>
    request<{ transcript: string; format: string }>("/api/audio/transcribe", {
      method: "POST",
      body: audio,
      headers: { "Content-Type": mimeType || "audio/webm" },
    }),
  speakAudio: async (text: string): Promise<Blob> => {
    const resp = await fetch("/api/audio/speak", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, output_format: "mp3" }),
    });
    if (!resp.ok) throw new APIError(resp.status, "Speech synthesis failed");
    return await resp.blob();
  },

  // Providers (Owner-only)
  listProviders: () => request<{ providers: ProviderEndpoint[] }>("/api/providers"),
  createProvider: (payload: {
    id: string;
    name: string;
    wire_style: WireStyle;
    base_url: string;
    default_model: string;
    api_key?: string;
    enabled?: boolean;
  }) => request<{ provider: ProviderEndpoint }>("/api/providers", { method: "POST", body: JSON.stringify(payload) }),
  deleteProvider: (id: string) =>
    request<{ deleted: boolean }>(`/api/providers/${encodeURIComponent(id)}`, { method: "DELETE" }),
  testProvider: (id: string) =>
    request<{ result: { ok: boolean; latency_ms: number; wire_style: string | null; error: string | null } }>(
      `/api/providers/${encodeURIComponent(id)}/test`,
      { method: "POST" }
    ),
  listGroups: () => request<{ groups: FailoverGroup[] }>("/api/provider-groups"),
  putGroup: (payload: FailoverGroup) =>
    request<{ group: FailoverGroup }>("/api/provider-groups", { method: "PUT", body: JSON.stringify(payload) }),

  // VPS Broker (used when vps-ops addon or broker challenge is active)
  vpsStatus: (workspaceId?: string) =>
    request<VPSStatus>(
      workspaceId ? `/api/vps/status?workspace_id=${encodeURIComponent(workspaceId)}` : "/api/vps/status"
    ),
  vpsAction: (payload: {
    method: string;
    params: Record<string, unknown>;
    workspace_id: string;
    approval_id?: string | null;
  }) => request<{ result: Record<string, unknown> }>("/api/vps/action", { method: "POST", body: JSON.stringify(payload) }),

  // Usage & Audit
  usageSummary: (groupBy: "user" | "workspace" | "session" | "model", workspaceId?: string) => {
    const qs = new URLSearchParams({ group_by: groupBy });
    if (workspaceId) qs.set("workspace_id", workspaceId);
    return request<{ group_by: string; items: UsageItem[] }>(`/api/usage/summary?${qs.toString()}`);
  },
  listAudit: (workspaceId?: string) => {
    const qs = workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : "";
    return request<{ events: AuditEvent[] }>(`/api/audit${qs}`);
  },

  // Plugins, Secrets & Creator Mode
  listPlugins: () => request<{ plugins: MountedPlugin[] }>("/api/plugins"),
  listBundledPlugins: () => request<{ bundled: BundledPluginItem[] }>("/api/plugins/bundled"),
  installBundledPlugin: (dirname: string, owner_granted_tier1 = false) =>
    request<{ installed: boolean; plugin_id: string; version: string }>("/api/plugins/install", {
      method: "POST",
      body: JSON.stringify({ dirname, owner_granted_tier1 }),
    }),
  listPluginSecrets: () => request<{ secrets: PluginSecretItem[] }>("/api/plugins/secrets"),
  setPluginSecret: (name: string, value: string) =>
    request<{ secret: PluginSecretItem }>("/api/plugins/secrets", {
      method: "POST",
      body: JSON.stringify({ name, value }),
    }),
  deletePluginSecret: (name: string) =>
    request<{ deleted: boolean; name: string }>(`/api/plugins/secrets/${encodeURIComponent(name)}`, {
      method: "DELETE",
    }),
  listStagedPlugins: () => request<{ staged: StagedPlugin[] }>("/api/plugins/staging"),
  approveStagedPlugin: (pluginId: string, rev: string, owner_granted_tier1 = false) =>
    request<{ staged: StagedPlugin }>(`/api/plugins/staging/${encodeURIComponent(pluginId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ rev, owner_granted_tier1 }),
    }),
  rejectStagedPlugin: (pluginId: string, rev: string) =>
    request<{ staged: StagedPlugin }>(`/api/plugins/staging/${encodeURIComponent(pluginId)}/reject`, {
      method: "POST",
      body: JSON.stringify({ rev }),
    }),
  removePlugin: (pluginId: string) =>
    request<{ removed: boolean }>(`/api/plugins/${encodeURIComponent(pluginId)}/remove`, { method: "POST" }),
  invokePluginRpc: (pluginId: string, action: string, params: Record<string, unknown>, workspace_id?: string | null) =>
    request<{ ok: boolean; result: unknown }>(`/api/plugins/${encodeURIComponent(pluginId)}/rpc`, {
      method: "POST",
      body: JSON.stringify({ action, params, ...(workspace_id ? { workspace_id } : {}) }),
    }),
};
