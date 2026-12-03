import { useState, type FormEvent } from "react";

export type DeclarativeBlock =
  | { type: "metric_card"; label: string; value: string; subtitle?: string }
  | { type: "markdown"; text: string; link_url?: string; link_label?: string }
  | { type: "table"; columns: string[]; rows: string[][] }
  | { type: "log_stream"; lines: string[] }
  | { type: "action_button"; label: string; action: string; params?: Record<string, unknown> }
  | {
      type: "form";
      title: string;
      action: string;
      submit_label?: string;
      fields: Array<{ name: string; label: string; placeholder?: string }>;
    };

interface DeclarativeRendererProps {
  blocks: DeclarativeBlock[];
  onAction?: (action: string, params: Record<string, unknown>) => void;
}

export function sanitizeSafeUrl(raw?: string): string | null {
  if (!raw || typeof raw !== "string") return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

function DeclarativeForm({
  block,
  onAction,
}: {
  block: Extract<DeclarativeBlock, { type: "form" }>;
  onAction?: (action: string, params: Record<string, unknown>) => void;
}) {
  const [values, setValues] = useState<Record<string, string>>({});
  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onAction?.(block.action, values);
  }
  return (
    <form onSubmit={handleSubmit} className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
      <div className="text-xs font-semibold text-slate-200">{block.title}</div>
      {block.fields.map((f) => (
        <div key={f.name}>
          <label className="block text-[11px] text-slate-400">{f.label}</label>
          <input
            type="text"
            placeholder={f.placeholder}
            value={values[f.name] ?? ""}
            onChange={(e) => setValues((prev) => ({ ...prev, [f.name]: e.target.value }))}
            className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>
      ))}
      <button
        type="submit"
        className="rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
      >
        {block.submit_label || "Submit"}
      </button>
    </form>
  );
}

/** Strict zero-HTML declarative JSON-UI renderer (never uses dangerouslySetInnerHTML). */
export function DeclarativeRenderer({ blocks, onAction }: DeclarativeRendererProps) {
  return (
    <div className="space-y-3" data-testid="declarative-ui-root">
      {blocks.map((block, idx) => {
        switch (block.type) {
          case "metric_card":
            return (
              <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="text-[11px] uppercase tracking-wider text-slate-400">{block.label}</div>
                <div className="mt-1 text-xl font-semibold text-emerald-300">{block.value}</div>
                {block.subtitle && <div className="mt-0.5 text-xs text-slate-500">{block.subtitle}</div>}
              </div>
            );
          case "markdown": {
            const safeHref = sanitizeSafeUrl(block.link_url);
            return (
              <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-200">
                <pre className="whitespace-pre-wrap font-sans">{block.text}</pre>
                {safeHref && (
                  <a
                    href={safeHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="mt-2 inline-block text-emerald-400 underline"
                  >
                    {block.link_label || safeHref}
                  </a>
                )}
              </div>
            );
          }
          case "table":
            return (
              <div key={idx} className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/70">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      {block.columns.map((c, ci) => (
                        <th key={ci} className="px-3 py-2">
                          {c}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800 text-slate-200">
                    {block.rows.map((row, ri) => (
                      <tr key={ri}>
                        {row.map((cell, ci) => (
                          <td key={ci} className="px-3 py-1.5 font-mono">
                            {cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case "log_stream":
            return (
              <pre
                key={idx}
                className="max-h-48 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300"
              >
                {block.lines.join("\n")}
              </pre>
            );
          case "action_button":
            return (
              <button
                key={idx}
                type="button"
                onClick={() => onAction?.(block.action, block.params ?? {})}
                className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
              >
                {block.label}
              </button>
            );
          case "form":
            return <DeclarativeForm key={idx} block={block} onAction={onAction} />;
          default:
            return null;
        }
      })}
    </div>
  );
}
