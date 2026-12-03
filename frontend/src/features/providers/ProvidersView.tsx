import { useEffect, useState, type FormEvent } from "react";
import { api, APIError } from "../../api/client";
import type { FailoverGroup, ProviderEndpoint, WireStyle } from "../../api/types";

export function ProvidersView() {
  const [providers, setProviders] = useState<ProviderEndpoint[]>([]);
  const [groups, setGroups] = useState<FailoverGroup[]>([]);
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [wireStyle, setWireStyle] = useState<WireStyle>("anthropic");
  const [baseUrl, setBaseUrl] = useState("https://api.anthropic.com");
  const [defaultModel, setDefaultModel] = useState("claude-sonnet-4-6");
  const [apiKey, setApiKey] = useState("");
  const [groupId, setGroupId] = useState("main");
  const [groupTargets, setGroupTargets] = useState("");
  const [testResults, setTestResults] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    try {
      const [{ providers: p }, { groups: g }] = await Promise.all([api.listProviders(), api.listGroups()]);
      setProviders(p);
      setGroups(g);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to load providers");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleAddProvider(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.createProvider({
        id: id.trim(),
        name: name.trim(),
        wire_style: wireStyle,
        base_url: baseUrl.trim(),
        default_model: defaultModel.trim(),
        api_key: apiKey || undefined,
      });
      setId("");
      setName("");
      setApiKey("");
      await refresh();
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to save provider");
    }
  }

  async function handleTest(providerId: string) {
    setTestResults((prev) => ({ ...prev, [providerId]: "Testing…" }));
    try {
      const { result } = await api.testProvider(providerId);
      setTestResults((prev) => ({
        ...prev,
        [providerId]: result.ok ? `OK (${result.latency_ms} ms)` : `Error: ${result.error}`,
      }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [providerId]: err instanceof APIError ? err.message : "Test failed",
      }));
    }
  }

  async function handleSaveGroup(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const parsed: Array<[string, string]> = groupTargets
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean)
        .map((pair) => {
          const [ep, model = ""] = pair.split(":");
          return [ep.trim(), model.trim()];
        });
      await api.putGroup({ id: groupId.trim(), ordered_targets: parsed, cooldown_seconds: 60 });
      setGroupTargets("");
      await refresh();
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to save failover group");
    }
  }

  return (
    <div className="space-y-6 p-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">LLM Providers & Failover Groups (CC-Switch)</h2>
        <p className="text-xs text-slate-400">
          Owner-only control plane. Keys are Fernet-encrypted on the server; only masked suffixes ever reach the UI.
        </p>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form onSubmit={handleAddProvider} className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 md:grid-cols-3">
        <input
          required
          placeholder="Endpoint ID (e.g. anthropic-1)"
          value={id}
          onChange={(e) => setId(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
        />
        <input
          required
          placeholder="Display name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
        />
        <select
          value={wireStyle}
          onChange={(e) => setWireStyle(e.target.value as WireStyle)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
        >
          <option value="anthropic">Anthropic Messages</option>
          <option value="openai_chat">OpenAI Chat Completions</option>
          <option value="openai_responses">OpenAI Responses</option>
          <option value="gemini">Google Gemini</option>
        </select>
        <input
          required
          placeholder="https://api.anthropic.com"
          value={baseUrl}
          onChange={(e) => setBaseUrl(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
        />
        <input
          required
          placeholder="Default model"
          value={defaultModel}
          onChange={(e) => setDefaultModel(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
        />
        <input
          type="password"
          autoComplete="off"
          placeholder="API Key (stored encrypted server-side)"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
        />
        <button
          type="submit"
          className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 md:col-span-3 md:justify-self-start"
        >
          Save Endpoint
        </button>
      </form>

      <div className="space-y-2">
        {providers.map((p) => (
          <div
            key={p.id}
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3"
          >
            <div>
              <div className="flex items-center gap-2">
                <span className="font-medium text-slate-100">{p.name}</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
                  {p.wire_style}
                </span>
                <span className="font-mono text-xs text-slate-400">key: …{p.api_key_hint || "none"}</span>
              </div>
              <div className="mt-0.5 font-mono text-xs text-slate-400">
                {p.base_url} · {p.default_model}
              </div>
            </div>
            <div className="flex items-center gap-2">
              {testResults[p.id] && <span className="text-xs text-slate-300">{testResults[p.id]}</span>}
              <button
                type="button"
                onClick={() => void handleTest(p.id)}
                className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-emerald-300 hover:border-emerald-500/50"
              >
                Test Connection
              </button>
              <button
                type="button"
                onClick={() => void api.deleteProvider(p.id).then(refresh).catch((e) => setError(e.message))}
                className="rounded-lg border border-rose-500/30 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-500/10"
              >
                Delete
              </button>
            </div>
          </div>
        ))}
      </div>

      <form onSubmit={handleSaveGroup} className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <h3 className="text-sm font-semibold text-slate-200">Ordered Failover Groups</h3>
        <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
          <input
            required
            placeholder="Group ID (main, subagent, vision)"
            value={groupId}
            onChange={(e) => setGroupId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <input
            required
            placeholder="endpoint1:model1, endpoint2:model2"
            value={groupTargets}
            onChange={(e) => setGroupTargets(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 md:col-span-2"
          />
        </div>
        <button
          type="submit"
          className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200"
        >
          Update Failover Group
        </button>
        <div className="space-y-1 pt-2">
          {groups.map((g) => (
            <div key={g.id} className="font-mono text-xs text-slate-300">
              <span className="text-emerald-300">{g.id}</span> →{" "}
              {g.ordered_targets.map(([ep, m]) => (m ? `${ep}:${m}` : ep)).join("  ➜  ") || "(empty)"}
            </div>
          ))}
        </div>
      </form>
    </div>
  );
}
