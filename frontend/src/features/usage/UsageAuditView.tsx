import { useEffect, useState } from "react";
import { api, APIError } from "../../api/client";
import type { AuditEvent, UsageItem, User } from "../../api/types";

interface UsageAuditViewProps {
  user: User;
  workspaceId: string | null;
}

export function UsageAuditView({ user, workspaceId }: UsageAuditViewProps) {
  const [groupBy, setGroupBy] = useState<"workspace" | "user" | "model">("workspace");
  const [items, setItems] = useState<UsageItem[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    const scopedWs = user.role === "owner" ? undefined : workspaceId ?? undefined;
    void Promise.all([
      api.usageSummary(groupBy, scopedWs).then((r) => setItems(r.items)),
      api.listAudit(scopedWs).then((r) => setEvents(r.events)),
    ]).catch((err) => setError(err instanceof APIError ? err.message : "Failed to load usage & audit"));
  }, [groupBy, workspaceId, user.role]);

  return (
    <div className="space-y-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Usage Ledger & Immutable Audit Log</h2>
          <p className="text-xs text-slate-400">Per-user, per-workspace, and per-model metering plus append-only audit trail.</p>
        </div>
        <select
          aria-label="Usage group by"
          value={groupBy}
          onChange={(e) => setGroupBy(e.target.value as "workspace" | "user" | "model")}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="workspace">By Workspace</option>
          <option value="user">By User</option>
          <option value="model">By Model</option>
        </select>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Scope</th>
              <th className="px-4 py-2.5">Total Tokens</th>
              <th className="px-4 py-2.5">Est. Cost (USD)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {items.map((row) => (
              <tr key={row.key}>
                <td className="px-4 py-2 font-mono text-slate-200">{row.label}</td>
                <td className="px-4 py-2 text-slate-300">{row.total_tokens.toLocaleString()}</td>
                <td className="px-4 py-2 font-mono text-emerald-300">${row.total_cost_usd.toFixed(4)}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={3} className="px-4 py-6 text-center text-slate-500">
                  No metered usage recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="border-b border-slate-800 bg-slate-950/60 px-4 py-2 text-xs font-semibold uppercase text-slate-400">
          Recent Audit Events
        </div>
        <div className="max-h-72 divide-y divide-slate-800 overflow-y-auto font-mono text-xs">
          {events.map((ev) => (
            <div key={ev.id} className="flex items-center justify-between gap-3 px-4 py-2">
              <span className="text-slate-300">
                [{ev.category}] {ev.action} {ev.target ? `→ ${ev.target}` : ""}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 uppercase ${
                  ev.decision === "deny" ? "bg-rose-500/20 text-rose-300" : "bg-emerald-500/15 text-emerald-300"
                }`}
              >
                {ev.decision}
              </span>
            </div>
          ))}
          {events.length === 0 && <div className="px-4 py-6 text-center text-slate-500">No audit events.</div>}
        </div>
      </div>
    </div>
  );
}
