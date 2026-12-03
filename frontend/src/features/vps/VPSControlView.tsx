import { useEffect, useState, type FormEvent } from "react";
import { api, APIError } from "../../api/client";
import type { Tier2ApprovalChallenge, User, VPSStatus } from "../../api/types";

interface VPSControlViewProps {
  user: User;
  workspaceId: string;
  brokerApprovalOrigin: string;
  pendingApproval: Tier2ApprovalChallenge | null;
  onPendingApproval: (challenge: Tier2ApprovalChallenge | null) => void;
}

export function VPSControlView({
  user,
  workspaceId,
  brokerApprovalOrigin,
  pendingApproval,
  onPendingApproval,
}: VPSControlViewProps) {
  const [status, setStatus] = useState<VPSStatus | null>(null);
  const [method, setMethod] = useState("host.exec");
  const [paramsJson, setParamsJson] = useState('{"argv":["uptime"]}');
  const [output, setOutput] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .vpsStatus(workspaceId)
      .then(setStatus)
      .catch((err) => setError(err instanceof APIError ? err.message : "Failed to load VPS status"));
  }, [workspaceId]);

  async function invokeAction(approvalId?: string) {
    setError(null);
    setOutput(null);
    try {
      const params = JSON.parse(paramsJson) as Record<string, unknown>;
      const { result } = await api.vpsAction({
        method,
        params,
        workspace_id: workspaceId,
        approval_id: approvalId ?? null,
      });
      if (result.status === "approval_required") {
        onPendingApproval(result as unknown as Tier2ApprovalChallenge);
      } else {
        onPendingApproval(null);
        setOutput(JSON.stringify(result, null, 2));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "VPS action failed");
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void invokeAction();
  }

  return (
    <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">VPS Host Broker Control</h2>
          <p className="text-xs text-slate-400">
            Dedicated host approval origin: <span className="font-mono text-emerald-300">{brokerApprovalOrigin}</span>
          </p>
        </div>
        <span
          className={`rounded-full px-3 py-1 text-xs font-medium ${
            status?.connected
              ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              : "border border-slate-700 bg-slate-800 text-slate-400"
          }`}
        >
          {status?.connected ? "Host Broker Connected" : "Host Broker Offline"}
        </span>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {pendingApproval && (
        <div
          data-testid="tier2-approval-handoff"
          className="space-y-3 rounded-xl border border-amber-500/50 bg-amber-500/10 p-4"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-amber-200">Tier 2 Host Approval Required</h3>
            <span className="font-mono text-xs text-amber-300">Expires: {pendingApproval.expires_at}</span>
          </div>
          <p className="text-xs text-amber-100/90">
            Verify this exact canonical action and SHA-256 hash on the dedicated host-only broker origin before executing.
          </p>
          <div className="space-y-1 rounded-lg bg-slate-950/80 p-3 font-mono text-xs text-slate-200">
            <div>approval_id: {pendingApproval.approval_id}</div>
            <div className="break-all">action_hash: {pendingApproval.action_hash}</div>
            <pre className="mt-2 whitespace-pre-wrap text-emerald-300">{pendingApproval.summary}</pre>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <a
              href={pendingApproval.approval_url}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-lg bg-amber-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-300"
            >
              Open Host Broker Approval Page
            </a>
            <button
              type="button"
              onClick={() => void invokeAction(pendingApproval.approval_id)}
              className="rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-3 py-2 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
            >
              Execute After Host Approval
            </button>
          </div>
        </div>
      )}

      {user.role === "owner" ? (
        <form onSubmit={handleSubmit} className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <select
              aria-label="Broker method"
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            >
              <option value="host.metrics">Tier 0 · host.metrics</option>
              <option value="container.list">Tier 0 · container.list</option>
              <option value="systemd.restart">Tier 1 · systemd.restart</option>
              <option value="proxy.reload">Tier 1 · proxy.reload</option>
              <option value="host.exec">Tier 2 · host.exec</option>
              <option value="host.file_patch">Tier 2 · host.file_patch</option>
              <option value="firewall.apply">Tier 2 · firewall.apply</option>
              <option value="systemd.unit_write">Tier 2 · systemd.unit_write</option>
            </select>
            <input
              aria-label="Broker params JSON"
              value={paramsJson}
              onChange={(e) => setParamsJson(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 md:col-span-2"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Invoke Broker Method
          </button>
        </form>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-xs text-slate-400">
          Tier 1 and Tier 2 VPS host operations require the Owner role.
        </div>
      )}

      {output && (
        <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-emerald-200">
          {output}
        </pre>
      )}
    </div>
  );
}
