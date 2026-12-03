import { useState } from "react";
import type { User } from "../../api/types";
import { PluginsView } from "../plugins/PluginsView";
import { ProvidersView } from "../providers/ProvidersView";
import { UsageAuditView } from "../usage/UsageAuditView";

type AdminSection = "providers" | "plugins" | "usage";

interface AdminViewProps {
  user: User;
  workspaceId: string | null;
  onPluginsChanged?: () => void;
}

export function AdminView({ user, workspaceId, onPluginsChanged }: AdminViewProps) {
  const defaultSection: AdminSection = user.role === "owner" ? "providers" : "plugins";
  const [section, setSection] = useState<AdminSection>(defaultSection);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center gap-2 border-b border-slate-800 bg-slate-900/50 px-6 py-2.5">
        {user.role === "owner" && (
          <button
            type="button"
            onClick={() => setSection("providers")}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              section === "providers"
                ? "dh-pill-active"
                : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            }`}
          >
            Providers
          </button>
        )}
        <button
          type="button"
          onClick={() => setSection("plugins")}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            section === "plugins"
              ? "dh-pill-active"
              : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
          }`}
        >
          Plugins & Secrets
        </button>
        <button
          type="button"
          onClick={() => setSection("usage")}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            section === "usage"
              ? "dh-pill-active"
              : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
          }`}
        >
          Usage & Audit
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {section === "providers" && user.role === "owner" ? (
          <ProvidersView />
        ) : section === "plugins" ? (
          <PluginsView user={user} onChanged={onPluginsChanged} />
        ) : (
          <UsageAuditView user={user} workspaceId={workspaceId} />
        )}
      </div>
    </div>
  );
}
