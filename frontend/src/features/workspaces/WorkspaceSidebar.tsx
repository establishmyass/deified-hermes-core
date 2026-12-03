import { useState, type FormEvent } from "react";
import { api, APIError } from "../../api/client";
import type { User, Workspace, WorkspaceKind } from "../../api/types";

interface WorkspaceSidebarProps {
  user: User;
  workspaces: Workspace[];
  activeId: string | null;
  onSelect: (id: string) => void;
  onCreated: (ws: Workspace) => void;
  onWiped: (id: string) => void;
}

export function WorkspaceSidebar({
  user,
  workspaces,
  activeId,
  onSelect,
  onCreated,
  onWiped,
}: WorkspaceSidebarProps) {
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [kind, setKind] = useState<WorkspaceKind>("personal");
  const [error, setError] = useState<string | null>(null);
  const [wipeConfirmId, setWipeConfirmId] = useState<string | null>(null);

  const canCreate = user.role !== "viewer";
  const activeWs = workspaces.find((w) => w.id === activeId) ?? null;
  const canWipeActive =
    activeWs !== null &&
    (user.role === "owner" || (user.role === "member" && activeWs.kind === "personal" && activeWs.owner_user_id === user.id));

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const safeSlug = (slug || name).toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
      const safeKind = (user.role === "owner" ? kind : "personal")
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, "-");
      const { workspace } = await api.createWorkspace({
        slug: safeSlug,
        name: name.trim(),
        kind: safeKind || "personal",
      });
      onCreated(workspace);
      setName("");
      setSlug("");
      setCreating(false);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to create workspace");
    }
  }

  async function handleExport(ws: Workspace) {
    setError(null);
    try {
      const blob = await api.exportWorkspaceBlob(ws.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${ws.slug}-export.tar.gz`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Export failed");
    }
  }

  async function handleWipe(ws: Workspace) {
    setError(null);
    try {
      await api.wipeWorkspace(ws.id);
      setWipeConfirmId(null);
      onWiped(ws.id);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Wipe failed");
    }
  }

  return (
    <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-900/70">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">Workspaces</span>
        {canCreate && (
          <button
            type="button"
            onClick={() => setCreating((v) => !v)}
            className="rounded-md bg-emerald-500/15 px-2 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
          >
            {creating ? "Close" : "+ New"}
          </button>
        )}
      </div>

      {error && (
        <div className="mx-3 mt-2 rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {creating && canCreate && (
        <form onSubmit={handleCreate} className="space-y-2 border-b border-slate-800 bg-slate-950/60 p-3">
          <input
            type="text"
            required
            placeholder="Workspace name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
          <input
            type="text"
            placeholder="slug (optional)"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100"
          />
          {user.role === "owner" ? (
            <>
              <input
                type="text"
                list="dh-workspace-profiles"
                placeholder="profile (e.g. personal, ecommerce, cyber)"
                value={kind}
                onChange={(e) => setKind(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-200"
              />
              <datalist id="dh-workspace-profiles">
                <option value="personal" />
                <option value="team" />
                <option value="engagement" />
                <option value="ecommerce" />
                <option value="cyber" />
                <option value="dev" />
                <option value="finance" />
                <option value="legal" />
              </datalist>
            </>
          ) : null}
          <button
            type="submit"
            className="w-full rounded bg-emerald-500 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Create Workspace
          </button>
        </form>
      )}

      <nav className="flex-1 space-y-1 overflow-y-auto p-2">
        {workspaces.map((ws) => {
          const selected = ws.id === activeId;
          return (
            <button
              key={ws.id}
              type="button"
              onClick={() => onSelect(ws.id)}
              className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-sm transition ${
                selected
                  ? "bg-emerald-500/15 text-emerald-200 ring-1 ring-emerald-500/30"
                  : "text-slate-300 hover:bg-slate-800/70"
              }`}
            >
              <span className="truncate font-medium">{ws.name}</span>
              <span className="ml-2 shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-400">
                {ws.kind}
              </span>
            </button>
          );
        })}
        {workspaces.length === 0 && (
          <p className="px-3 py-6 text-center text-xs text-slate-500">No active workspaces</p>
        )}
      </nav>

      {activeWs && canWipeActive && (
        <div className="space-y-2 border-t border-slate-800 p-3">
          <button
            type="button"
            onClick={() => void handleExport(activeWs)}
            className="w-full rounded border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:border-slate-500"
          >
            Export Signed .tar.gz
          </button>
          {wipeConfirmId === activeWs.id ? (
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => void handleWipe(activeWs)}
                className="flex-1 rounded bg-rose-600 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
              >
                Confirm Wipe
              </button>
              <button
                type="button"
                onClick={() => setWipeConfirmId(null)}
                className="rounded border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300"
              >
                Cancel
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setWipeConfirmId(activeWs.id)}
              className="w-full rounded border border-rose-500/40 px-2.5 py-1.5 text-xs text-rose-300 hover:bg-rose-500/10"
            >
              Secure Wipe Workspace
            </button>
          )}
        </div>
      )}
    </aside>
  );
}
