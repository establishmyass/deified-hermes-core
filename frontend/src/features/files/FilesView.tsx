import { useEffect, useState, type ChangeEvent } from "react";
import { api, APIError } from "../../api/client";
import type { User, WorkspaceFile } from "../../api/types";

interface FilesViewProps {
  user: User;
  workspaceId: string;
}

export function FilesView({ user, workspaceId }: FilesViewProps) {
  const [files, setFiles] = useState<WorkspaceFile[]>([]);
  const [subpath, setSubpath] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const canUpload = user.role !== "viewer";

  async function refresh() {
    try {
      const { files: list } = await api.listFiles(workspaceId);
      setFiles(list);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to load files");
    }
  }

  useEffect(() => {
    void refresh();
  }, [workspaceId]);

  async function handleUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setBusy(true);
    try {
      const target = subpath.trim() ? `${subpath.trim().replace(/^\/+|\/+$/g, "")}/${file.name}` : file.name;
      await api.uploadFile(workspaceId, target, file);
      await refresh();
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Upload failed");
    } finally {
      setBusy(false);
      e.target.value = "";
    }
  }

  async function handleDownload(relPath: string) {
    setError(null);
    try {
      const { download_url } = await api.mintDownloadTicket(workspaceId, relPath);
      window.location.assign(download_url);
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Download failed");
    }
  }

  return (
    <div className="space-y-4 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Workspace Files</h2>
          <p className="text-xs text-slate-400">
            FD-anchored workspace storage with single-use signed download tickets.
          </p>
        </div>
        {canUpload && (
          <div className="flex items-center gap-2">
            <input
              type="text"
              placeholder="Optional folder (e.g. notes)"
              value={subpath}
              onChange={(e) => setSubpath(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            />
            <label className="cursor-pointer rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400">
              {busy ? "Uploading…" : "Upload File"}
              <input type="file" className="hidden" disabled={busy} onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
        )}
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Path</th>
              <th className="px-4 py-2.5">Size</th>
              <th className="px-4 py-2.5 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {files.map((f) => (
              <tr key={f.path} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5 font-mono text-xs text-slate-200">{f.path}</td>
                <td className="px-4 py-2.5 text-xs text-slate-400">{f.size.toLocaleString()} B</td>
                <td className="px-4 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => void handleDownload(f.path)}
                    className="rounded border border-slate-700 px-2.5 py-1 text-xs text-emerald-300 hover:border-emerald-500/50"
                  >
                    Download
                  </button>
                </td>
              </tr>
            ))}
            {files.length === 0 && (
              <tr>
                <td colSpan={3} className="px-4 py-8 text-center text-xs text-slate-500">
                  No files in this workspace yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
