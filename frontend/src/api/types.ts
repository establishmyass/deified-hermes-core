export type GlobalRole = "owner" | "member" | "viewer";
export type WorkspaceKind = string;
export type WorkspaceRole = "admin" | "editor" | "viewer";
export type WireStyle = "openai_chat" | "openai_responses" | "anthropic" | "gemini";

export interface User {
  id: string;
  username: string;
  display_name: string;
  role: GlobalRole;
  has_totp: boolean;
  has_webauthn: boolean;
  token_budget_monthly: number | null;
  usd_budget_monthly: number | null;
  disabled_at: number | null;
  created_at: number;
}

export interface Workspace {
  id: string;
  slug: string;
  name: string;
  kind: WorkspaceKind;
  owner_user_id: string;
  default_model_group: string;
  metadata?: Record<string, unknown>;
  status: string;
  created_at: number;
}

export interface WorkspaceMember {
  user_id: string;
  username: string;
  display_name: string;
  global_role: GlobalRole;
  workspace_role: WorkspaceRole;
  added_at: number;
}

export interface Session {
  id: string;
  workspace_id: string;
  title: string;
  mode: "solo" | "team_room";
  trigger_mode: "always" | "mention";
  created_by_user_id: string;
  has_active_turn_lock: boolean;
  created_at: number;
  updated_at: number;
}

export interface ToolCallSummary {
  id?: string;
  name?: string;
  arguments?: string;
}

export interface ChatMessage {
  id: string;
  session_id: string;
  workspace_id: string;
  seq: number;
  role: "user" | "assistant" | "system";
  actor_user_id: string | null;
  content: Record<string, unknown>;
  content_text: string;
  tool_calls: Array<ToolCallSummary & Record<string, unknown>> | null;
  created_at: number;
}

export interface WorkspaceFile {
  path: string;
  size: number;
  mtime: number;
}

export interface ProviderEndpoint {
  id: string;
  name: string;
  wire_style: WireStyle;
  base_url: string;
  default_model: string;
  models: string[];
  timeout_sec: number;
  enabled: boolean;
  auth_mode: "api_key" | "bearer";
  api_key_hint: string;
  extra_headers: Record<string, string>;
}

export interface FailoverGroup {
  id: string;
  ordered_targets: Array<[string, string]>;
  cooldown_seconds: number;
}

export interface VPSStatus {
  connected: boolean;
  broker_approval_origin: string;
  can_mutate: boolean;
  metrics: Record<string, unknown> | null;
}

export interface Tier2ApprovalChallenge {
  status: "approval_required";
  approval_id: string;
  action_hash: string;
  expires_at: string;
  summary: string;
  approval_url: string;
  method?: string;
}

export interface UsageItem {
  key: string;
  label: string;
  total_tokens: number;
  cache_read_tokens?: number;
  total_cost_usd: number;
}

export interface AuditEvent {
  id: string;
  actor_user_id: string | null;
  workspace_id: string | null;
  category: string;
  action: string;
  target: string | null;
  decision: "allow" | "deny" | "log";
  metadata: Record<string, unknown>;
  created_at: number;
}

export interface BundledPluginItem {
  dirname: string;
  id: string;
  name: string;
  version: string;
  mounted: boolean;
  required_secrets: string[];
  requires_tier1: boolean;
}

export interface PluginSecretItem {
  name: string;
  hint: string;
  updated_by_user_id: string | null;
  updated_at: number;
}

export interface PresenceMember {
  user_id: string;
  username: string;
  display_name: string;
  role: GlobalRole;
}

export type WSEvent =
  | { type: "presence.update"; session_id: string; members: PresenceMember[] }
  | { type: "presence.pong" }
  | { type: "room.typing"; session_id: string; user_id: string; display_name: string; typing: boolean }
  | { type: "message.committed"; message: ChatMessage }
  | { type: "turn.delta"; session_id: string; delta: string }
  | { type: "turn.tool"; session_id: string; call_id: string; tool: string; status: "running" | "done" }
  | {
      type: "approval.requested";
      workspace_id: string;
      method: string;
      approval_id: string;
      action_hash: string;
      expires_at: string;
      summary: string;
      approval_url: string;
    }
  | { type: "error"; code: number; error: string };
