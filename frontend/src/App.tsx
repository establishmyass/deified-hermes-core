import { useCallback, useEffect, useMemo, useState, type CSSProperties } from "react";
import { api } from "./api/client";
import type { Tier2ApprovalChallenge, User, Workspace } from "./api/types";
import { AdminView } from "./features/admin/AdminView";
import { LoginView } from "./features/auth/LoginView";
import type { MountedPlugin } from "./features/plugins/PluginsView";
import { WorkspaceSidebar } from "./features/workspaces/WorkspaceSidebar";
import { WorkspaceView } from "./features/workspaces/WorkspaceView";

type CoreSurface = "workspace" | "settings";

const SAFE_HEX_COLOR = /^#[0-9a-fA-F]{6}$/;

function buildWorkspaceThemeStyle(ws: Workspace | null): CSSProperties {
  const theme = ws?.metadata && typeof ws.metadata.theme === "object" && ws.metadata.theme !== null
    ? (ws.metadata.theme as Record<string, unknown>)
    : null;
  if (!theme) return {};
  const style: Record<string, string> = {};
  if (typeof theme.bg === "string" && SAFE_HEX_COLOR.test(theme.bg)) style["--dh-bg"] = theme.bg;
  if (typeof theme.surface === "string" && SAFE_HEX_COLOR.test(theme.surface)) style["--dh-surface"] = theme.surface;
  if (typeof theme.ink === "string" && SAFE_HEX_COLOR.test(theme.ink)) style["--dh-ink"] = theme.ink;
  if (typeof theme.accent === "string" && SAFE_HEX_COLOR.test(theme.accent)) style["--dh-accent"] = theme.accent;
  return style as CSSProperties;
}

export function App() {
  const [booting, setBooting] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [approvalOrigin, setApprovalOrigin] = useState("");
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [mountedPlugins, setMountedPlugins] = useState<MountedPlugin[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string | null>(null);
  const [surface, setSurface] = useState<CoreSurface>("workspace");
  const [pendingApproval, setPendingApproval] = useState<Tier2ApprovalChallenge | null>(null);

  const refreshPlugins = useCallback(async () => {
    try {
      const { plugins } = await api.listPlugins();
      setMountedPlugins(plugins);
    } catch {
      setMountedPlugins([]);
    }
  }, []);

  const loadWorkspaces = useCallback(async () => {
    const [{ workspaces: list }] = await Promise.all([api.listWorkspaces(), refreshPlugins()]);
    setWorkspaces(list);
    setActiveWorkspaceId((prev) => (prev && list.some((w) => w.id === prev) ? prev : list[0]?.id ?? null));
  }, [refreshPlugins]);

  useEffect(() => {
    let cancelled = false;
    void api
      .me()
      .then(async ({ user: u, broker_approval_origin }) => {
        if (cancelled) return;
        setUser(u);
        setApprovalOrigin(broker_approval_origin);
        await loadWorkspaces();
      })
      .catch(() => {
        if (!cancelled) setUser(null);
      })
      .finally(() => {
        if (!cancelled) setBooting(false);
      });
    return () => {
      cancelled = true;
    };
  }, [loadWorkspaces]);

  const activeWorkspace = useMemo(
    () => workspaces.find((w) => w.id === activeWorkspaceId) ?? null,
    [workspaces, activeWorkspaceId]
  );

  const themeStyle = useMemo(() => buildWorkspaceThemeStyle(activeWorkspace), [activeWorkspace]);

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Loading Deified Hermes Core…
      </div>
    );
  }

  if (!user) {
    return (
      <LoginView
        onAuthenticated={(u, origin) => {
          setUser(u);
          setApprovalOrigin(origin);
          void loadWorkspaces();
        }}
      />
    );
  }

  async function handleLogout() {
    await api.logout().catch(() => {});
    setUser(null);
    setWorkspaces([]);
    setMountedPlugins([]);
    setActiveWorkspaceId(null);
    setPendingApproval(null);
  }

  return (
    <div style={themeStyle} className="dh-shell flex h-screen flex-col">
      <header className="dh-header flex items-center justify-between border-b px-4 py-2.5">
        <div className="flex items-center gap-4">
          <span className="dh-brand font-semibold tracking-tight">Deified Hermes</span>
          <nav className="flex items-center gap-1" aria-label="Main navigation">
            <button
              type="button"
              onClick={() => setSurface("workspace")}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                surface === "workspace"
                  ? "dh-pill-active"
                  : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
              }`}
            >
              Workspace
            </button>
            {user.role !== "viewer" && (
              <button
                type="button"
                onClick={() => setSurface("settings")}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  surface === "settings"
                    ? "dh-pill-active"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`}
              >
                Settings
              </button>
            )}
          </nav>
        </div>

        <div className="flex items-center gap-3 text-xs">
          {pendingApproval && (
            <button
              type="button"
              onClick={() => setSurface("workspace")}
              className="rounded-full border border-amber-500/50 bg-amber-500/15 px-2.5 py-1 font-medium text-amber-200"
            >
              Tier 2 Approval Pending
            </button>
          )}
          <span className="text-slate-300">{user.display_name}</span>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] uppercase text-emerald-300">
            {user.role}
          </span>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-300 hover:border-slate-500"
          >
            Sign Out
          </button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        {surface === "workspace" && (
          <WorkspaceSidebar
            user={user}
            workspaces={workspaces}
            activeId={activeWorkspaceId}
            onSelect={setActiveWorkspaceId}
            onCreated={(ws) => {
              setWorkspaces((prev) => [ws, ...prev]);
              setActiveWorkspaceId(ws.id);
            }}
            onWiped={(id) => {
              setWorkspaces((prev) => {
                const next = prev.filter((w) => w.id !== id);
                setActiveWorkspaceId(next[0]?.id ?? null);
                return next;
              });
            }}
          />
        )}

        <main className="min-h-0 flex-1 overflow-y-auto">
          {surface === "settings" && user.role !== "viewer" ? (
            <AdminView
              user={user}
              workspaceId={activeWorkspaceId}
              onPluginsChanged={() => void refreshPlugins()}
            />
          ) : !activeWorkspace ? (
            <div className="flex h-full items-center justify-center text-sm text-slate-500">
              Select or create a workspace to begin.
            </div>
          ) : (
            <WorkspaceView
              user={user}
              workspace={activeWorkspace}
              mountedPlugins={mountedPlugins}
              brokerApprovalOrigin={approvalOrigin}
              pendingApproval={pendingApproval}
              onPendingApproval={setPendingApproval}
            />
          )}
        </main>
      </div>
    </div>
  );
}
