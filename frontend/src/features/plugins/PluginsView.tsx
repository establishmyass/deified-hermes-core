import { useEffect, useState, type FormEvent } from "react";
import { api, APIError } from "../../api/client";
import type { BundledPluginItem, PluginSecretItem, User } from "../../api/types";
import { DeclarativeRenderer, type DeclarativeBlock } from "../../plugin-bridge/DeclarativeRenderer";
import { SandboxedIframeHost } from "../../plugin-bridge/SandboxedIframeHost";

export interface MountedUISlot {
  slot_id: string;
  mode: string;
  surface?: string;
  title?: string;
  config: Record<string, unknown>;
}

export interface MountedPlugin {
  id: string;
  name: string;
  version: string;
  tier: string;
  permissions: {
    secrets: string[];
    network_egress: string[];
    workspace_fs: string;
    external_control: string;
    ui_widget: string;
    routes: string[];
  };
  ui_slots: MountedUISlot[];
}

export interface StagedPlugin {
  plugin_id: string;
  rev: string;
  status: string;
  tree_digest: string | null;
  tier: string | null;
  name: string;
  version: string | null;
  permissions: MountedPlugin["permissions"] | null;
  sandbox_report: {
    passed: boolean;
    duration_ms: number;
    tools_registered: string[];
    errors: string[];
  } | null;
  auto_approve_eligible: boolean;
  escalation_reasons: string[];
}

interface PluginsViewProps {
  user: User;
  onChanged?: () => void;
}

export function PluginsView({ user, onChanged }: PluginsViewProps) {
  const [plugins, setPlugins] = useState<MountedPlugin[]>([]);
  const [bundled, setBundled] = useState<BundledPluginItem[]>([]);
  const [secrets, setSecrets] = useState<PluginSecretItem[]>([]);
  const [staged, setStaged] = useState<StagedPlugin[]>([]);
  const [secretName, setSecretName] = useState("");
  const [secretValue, setSecretValue] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const { plugins: p } = await api.listPlugins();
      setPlugins(p);
      if (user.role === "owner") {
        const [{ bundled: b }, { secrets: sec }, { staged: st }] = await Promise.all([
          api.listBundledPlugins(),
          api.listPluginSecrets(),
          api.listStagedPlugins(),
        ]);
        setBundled(b);
        setSecrets(sec);
        setStaged(st);
      }
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to load plugins");
    }
  }

  useEffect(() => {
    void refresh();
  }, [user.role]);

  async function handleSaveSecret(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.setPluginSecret(secretName.trim(), secretValue);
      setSecretName("");
      setSecretValue("");
      await refresh();
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to store plugin secret");
    }
  }

  async function handleInstallBundled(item: BundledPluginItem) {
    setError(null);
    try {
      await api.installBundledPlugin(item.dirname, item.requires_tier1);
      await refresh();
      onChanged?.();
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to install addon");
    }
  }

  async function handleRemove(pluginId: string) {
    setError(null);
    try {
      await api.removePlugin(pluginId);
      await refresh();
      onChanged?.();
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to unload plugin");
    }
  }

  return (
    <div className="space-y-8 p-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Plugin Addons & Encrypted Secret Vault</h2>
        <p className="text-xs text-slate-400">
          Core stays minimal; install isolated addons on demand and manage Fernet-encrypted plugin credentials here.
        </p>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {user.role === "owner" && bundled.length > 0 && (
        <section className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Available Addon Packs ({bundled.length})</h3>
          <div className="grid gap-3 md:grid-cols-2">
            {bundled.map((item) => (
              <div
                key={item.dirname}
                className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3.5"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium text-slate-100">{item.name}</span>
                    <span className="font-mono text-[11px] text-slate-400">{item.version}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-400">
                    plugins/{item.dirname}
                    {item.required_secrets.length > 0 && ` · needs: ${item.required_secrets.join(", ")}`}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleInstallBundled(item)}
                  className="shrink-0 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
                >
                  {item.mounted ? "Reload" : "Install"}
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {user.role === "owner" && (
        <section className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Encrypted Plugin Secrets ({secrets.length})</h3>
          <form onSubmit={(e) => void handleSaveSecret(e)} className="flex flex-wrap items-end gap-2">
            <div>
              <label htmlFor="plugin-secret-name" className="block text-[11px] text-slate-400">
                Secret Name (UPPERCASE)
              </label>
              <input
                id="plugin-secret-name"
                type="text"
                placeholder="SHOPIFY_ACCESS_TOKEN"
                value={secretName}
                onChange={(e) => setSecretName(e.target.value)}
                className="mt-1 w-56 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-100"
              />
            </div>
            <div className="flex-1 min-w-[200px]">
              <label htmlFor="plugin-secret-value" className="block text-[11px] text-slate-400">
                Plaintext Value (Encrypted at Rest)
              </label>
              <input
                id="plugin-secret-value"
                type="password"
                placeholder="Secret token..."
                value={secretValue}
                onChange={(e) => setSecretValue(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Save Secret
            </button>
          </form>

          {secrets.length > 0 && (
            <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-900/50">
              {secrets.map((s) => (
                <div key={s.name} className="flex items-center justify-between px-4 py-2 text-xs">
                  <div className="font-mono text-slate-200">
                    {s.name} <span className="text-slate-500">••••{s.hint}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      void api.deletePluginSecret(s.name).then(refresh).catch((e) => setError(e.message))
                    }
                    className="text-rose-300 hover:underline"
                  >
                    Delete
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">Mounted Addons ({plugins.length})</h3>
        {plugins.map((p) => (
          <div key={p.id} className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-medium text-slate-100">{p.name}</span>
                <span className="font-mono text-xs text-slate-400">
                  {p.id}@{p.version}
                </span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
                  tier:{p.tier}
                </span>
              </div>
              {user.role === "owner" && (
                <button
                  type="button"
                  onClick={() => void handleRemove(p.id)}
                  className="rounded border border-rose-500/30 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-500/10"
                >
                  Unload
                </button>
              )}
            </div>

            <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-300">
              <span className="rounded bg-slate-800 px-2 py-0.5">fs:{p.permissions.workspace_fs}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">broker:{p.permissions.external_control}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">ui:{p.permissions.ui_widget}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">
                egress:{p.permissions.network_egress.join(",") || "none"}
              </span>
              {p.permissions.secrets.length > 0 && (
                <span className="rounded bg-amber-500/20 px-2 py-0.5 text-amber-200">
                  secrets:{p.permissions.secrets.join(",")}
                </span>
              )}
            </div>

            {p.ui_slots.map((slot) => (
              <div key={slot.slot_id} className="pt-2">
                {slot.mode === "declarative" && Array.isArray(slot.config.blocks) ? (
                  <DeclarativeRenderer
                    blocks={slot.config.blocks as DeclarativeBlock[]}
                    onAction={(action, params) => void api.invokePluginRpc(p.id, action, params)}
                  />
                ) : slot.mode === "sandboxed_iframe" && typeof slot.config.html === "string" ? (
                  <SandboxedIframeHost
                    pluginId={p.id}
                    title={`${p.name} — ${slot.slot_id}`}
                    htmlBody={slot.config.html}
                  />
                ) : null}
              </div>
            ))}
          </div>
        ))}
        {plugins.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
            No isolated addons mounted. Core is running pure and minimal.
          </div>
        )}
      </section>

      {user.role === "owner" && staged.length > 0 && (
        <section className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Creator Mode Staging Review ({staged.length})</h3>
          {staged.map((item) => (
            <div
              key={`${item.plugin_id}@${item.rev}`}
              className="space-y-2 rounded-xl border border-amber-500/30 bg-slate-900/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-sm text-amber-200">
                    {item.plugin_id}@{item.rev}
                  </span>
                  <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] uppercase text-slate-300">
                    {item.status}
                  </span>
                </div>
                {item.status === "pending_approval" && (
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        void api
                          .approveStagedPlugin(item.plugin_id, item.rev)
                          .then(async () => {
                            await refresh();
                            onChanged?.();
                          })
                          .catch((e) => setError(e.message))
                      }
                      className="rounded-lg bg-emerald-500 px-3 py-1 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                    >
                      Approve & Promote
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void api.rejectStagedPlugin(item.plugin_id, item.rev).then(refresh).catch((e) => setError(e.message))
                      }
                      className="rounded-lg border border-rose-500/40 px-3 py-1 text-xs text-rose-300 hover:bg-rose-500/10"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
