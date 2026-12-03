import { useState } from "react";
import { api } from "../../api/client";
import type { Tier2ApprovalChallenge, User, Workspace } from "../../api/types";
import { DeclarativeRenderer, type DeclarativeBlock } from "../../plugin-bridge/DeclarativeRenderer";
import { SandboxedIframeHost } from "../../plugin-bridge/SandboxedIframeHost";
import { ChatRoomView } from "../chat/ChatRoomView";
import { FilesView } from "../files/FilesView";
import type { MountedPlugin, MountedUISlot } from "../plugins/PluginsView";
import { VPSControlView } from "../vps/VPSControlView";

interface WorkspaceViewProps {
  user: User;
  workspace: Workspace;
  mountedPlugins: MountedPlugin[];
  brokerApprovalOrigin: string;
  pendingApproval: Tier2ApprovalChallenge | null;
  onPendingApproval: (challenge: Tier2ApprovalChallenge | null) => void;
}

interface BoundSlot {
  pluginId: string;
  pluginName: string;
  slot: MountedUISlot;
}

export function WorkspaceView({
  user,
  workspace,
  mountedPlugins,
  brokerApprovalOrigin,
  pendingApproval,
  onPendingApproval,
}: WorkspaceViewProps) {
  const [activeSurface, setActiveSurface] = useState<string>("conversation");
  const [filesOpen, setFilesOpen] = useState<boolean>(false);
  const [addonsOpen, setAddonsOpen] = useState<boolean>(false);
  const [rpcFeedback, setRpcFeedback] = useState<string | null>(null);

  const tabSlots: BoundSlot[] = [];
  const sideSlots: BoundSlot[] = [];

  for (const p of mountedPlugins) {
    for (const s of p.ui_slots) {
      const surf = s.surface || String(s.config.surface || "side_panel");
      if (surf === "workspace_tab") {
        tabSlots.push({ pluginId: p.id, pluginName: p.name, slot: s });
      } else {
        sideSlots.push({ pluginId: p.id, pluginName: p.name, slot: s });
      }
    }
  }

  const activeTabSlot = tabSlots.find((item) => item.slot.slot_id === activeSurface) ?? null;

  async function runSlotAction(pluginId: string, action: string, params: Record<string, unknown>) {
    setRpcFeedback(null);
    try {
      const res = await api.invokePluginRpc(pluginId, action, params, workspace.id);
      setRpcFeedback(JSON.stringify(res.result));
    } catch (err) {
      setRpcFeedback(err instanceof Error ? err.message : "Addon RPC failed");
    }
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Minimal Workspace Sub-Header: Conversation + Dynamic Plugin Tabs + Files/Addons Drawers */}
      <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/50 px-4 py-2">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveSurface("conversation")}
            className={`rounded-lg px-3 py-1 text-xs font-medium transition ${
              activeSurface === "conversation"
                ? "dh-pill-active"
                : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            }`}
          >
            Conversation
          </button>

          {tabSlots.map(({ slot }) => {
            const label = slot.title || String(slot.config.title || slot.slot_id);
            return (
              <button
                key={slot.slot_id}
                type="button"
                onClick={() => setActiveSurface(slot.slot_id)}
                className={`rounded-lg px-3 py-1 text-xs font-medium transition ${
                  activeSurface === slot.slot_id
                    ? "dh-pill-active"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`}
              >
                {label}
              </button>
            );
          })}

          <span className="ml-2 rounded bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-400">
            {workspace.kind}
          </span>
        </div>

        <div className="flex items-center gap-2">
          {sideSlots.length > 0 && (
            <button
              type="button"
              onClick={() => setAddonsOpen((v) => !v)}
              className={`rounded-lg border px-2.5 py-1 text-xs transition ${
                addonsOpen
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border-slate-700 text-slate-300 hover:border-slate-500"
              }`}
            >
              Addons ({sideSlots.length})
            </button>
          )}
          <button
            type="button"
            onClick={() => setFilesOpen((v) => !v)}
            className={`rounded-lg border px-2.5 py-1 text-xs transition ${
              filesOpen
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                : "border-slate-700 text-slate-300 hover:border-slate-500"
            }`}
          >
            Files
          </button>
        </div>
      </div>

      {/* Cross-origin Tier 2 Hardware Approval Banner (shown only when a pending challenge exists) */}
      {pendingApproval && (
        <div
          data-testid="workspace-tier2-banner"
          className="flex flex-wrap items-center justify-between gap-3 border-b border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-100"
        >
          <div>
            <span className="font-semibold">Hardware Approval Pending:</span>{" "}
            <span className="font-mono">{pendingApproval.approval_id}</span> ·{" "}
            <span className="font-mono text-[11px] text-amber-200/90">{pendingApproval.summary}</span>
          </div>
          <div className="flex items-center gap-2">
            <a
              href={pendingApproval.approval_url}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-lg bg-amber-400 px-3 py-1 font-semibold text-slate-950 hover:bg-amber-300"
            >
              Approve on Isolated Origin
            </a>
            <button
              type="button"
              onClick={() => onPendingApproval(null)}
              className="rounded border border-amber-400/40 px-2 py-1 text-amber-200"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {/* Main Content + Optional Collapsible Side Drawers */}
      <div className="flex min-h-0 flex-1">
        <div className="min-h-0 flex-1 overflow-y-auto">
          {activeTabSlot ? (
            <div className="space-y-4 p-4">
              {activeTabSlot.slot.config.vps_console === true && user.role !== "viewer" && (
                <VPSControlView
                  user={user}
                  workspaceId={workspace.id}
                  brokerApprovalOrigin={brokerApprovalOrigin}
                  pendingApproval={pendingApproval}
                  onPendingApproval={onPendingApproval}
                />
              )}
              {activeTabSlot.slot.mode === "declarative" && Array.isArray(activeTabSlot.slot.config.blocks) && (
                <DeclarativeRenderer
                  blocks={activeTabSlot.slot.config.blocks as DeclarativeBlock[]}
                  onAction={(action, params) => void runSlotAction(activeTabSlot.pluginId, action, params)}
                />
              )}
              {activeTabSlot.slot.mode === "sandboxed_iframe" &&
                typeof activeTabSlot.slot.config.html === "string" && (
                  <SandboxedIframeHost
                    pluginId={activeTabSlot.pluginId}
                    title={activeTabSlot.slot.title || activeTabSlot.slot.slot_id}
                    htmlBody={activeTabSlot.slot.config.html}
                    dispatchRPC={(pid, action, params) => api.invokePluginRpc(pid, action, params, workspace.id)}
                  />
                )}
              {rpcFeedback && (
                <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900 p-3 font-mono text-xs text-slate-200">
                  {rpcFeedback}
                </pre>
              )}
            </div>
          ) : (
            <ChatRoomView
              user={user}
              workspaceId={workspace.id}
              onApprovalRequested={onPendingApproval}
            />
          )}
        </div>

        {addonsOpen && sideSlots.length > 0 && (
          <aside className="w-80 shrink-0 space-y-4 overflow-y-auto border-l border-slate-800 bg-slate-900/40 p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-400">Workspace Addons</h3>
            {sideSlots.map(({ pluginId, pluginName, slot }) => (
              <div key={slot.slot_id} className="space-y-2 rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                <div className="text-xs font-medium text-slate-200">
                  {slot.title || pluginName}
                </div>
                {slot.mode === "declarative" && Array.isArray(slot.config.blocks) ? (
                  <DeclarativeRenderer
                    blocks={slot.config.blocks as DeclarativeBlock[]}
                    onAction={(action, params) => void runSlotAction(pluginId, action, params)}
                  />
                ) : slot.mode === "sandboxed_iframe" && typeof slot.config.html === "string" ? (
                  <SandboxedIframeHost
                    pluginId={pluginId}
                    title={`${pluginName} — ${slot.slot_id}`}
                    htmlBody={slot.config.html}
                    dispatchRPC={(pid, action, params) => api.invokePluginRpc(pid, action, params, workspace.id)}
                  />
                ) : null}
              </div>
            ))}
          </aside>
        )}

        {filesOpen && (
          <aside className="w-96 shrink-0 overflow-y-auto border-l border-slate-800 bg-slate-900/40">
            <FilesView user={user} workspaceId={workspace.id} />
          </aside>
        )}
      </div>
    </div>
  );
}
