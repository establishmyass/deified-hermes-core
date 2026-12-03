import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, APIError } from "../../api/client";
import type { ChatMessage, PresenceMember, Session, Tier2ApprovalChallenge, User } from "../../api/types";
import { RoomSocket } from "../../api/ws";
import { VoiceControls } from "../voice/VoiceControls";

interface ChatRoomViewProps {
  user: User;
  workspaceId: string;
  onApprovalRequested: (challenge: Tier2ApprovalChallenge) => void;
}

export function ChatRoomView({ user, workspaceId, onApprovalRequested }: ChatRoomViewProps) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [streamingDelta, setStreamingDelta] = useState<string>("");
  const [activeTools, setActiveTools] = useState<Array<{ callId: string; tool: string; status: "running" | "done" }>>([]);
  const [presence, setPresence] = useState<PresenceMember[]>([]);
  const [typingUsers, setTypingUsers] = useState<string[]>([]);
  const [connected, setConnected] = useState(false);
  const [draft, setDraft] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newMode, setNewMode] = useState<"solo" | "team_room">("team_room");
  const [newTrigger, setNewTrigger] = useState<"always" | "mention">("mention");
  const [error, setError] = useState<string | null>(null);
  const socketRef = useRef<RoomSocket | null>(null);

  const isViewer = user.role === "viewer";
  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? null;

  useEffect(() => {
    let cancelled = false;
    setSessions([]);
    setActiveSessionId(null);
    setMessages([]);
    void api.listSessions(workspaceId).then(({ sessions: list }) => {
      if (cancelled) return;
      setSessions(list);
      if (list.length > 0) setActiveSessionId(list[0].id);
    });
    return () => {
      cancelled = true;
    };
  }, [workspaceId]);

  useEffect(() => {
    if (!activeSessionId) return;
    let cancelled = false;
    setStreamingDelta("");
    setActiveTools([]);
    setTypingUsers([]);
    void api.listMessages(workspaceId, activeSessionId).then(({ messages: history }) => {
      if (!cancelled) setMessages(history);
    });

    const sock = new RoomSocket(
      workspaceId,
      activeSessionId,
      (ev) => {
        if (ev.type === "presence.update") {
          setPresence(ev.members);
        } else if (ev.type === "room.typing") {
          setTypingUsers((prev) =>
            ev.typing
              ? Array.from(new Set([...prev, ev.display_name]))
              : prev.filter((name) => name !== ev.display_name)
          );
        } else if (ev.type === "turn.delta") {
          setStreamingDelta((prev) => prev + ev.delta);
        } else if (ev.type === "turn.tool") {
          setActiveTools((prev) => {
            const idx = prev.findIndex((item) => item.callId === ev.call_id);
            if (idx === -1) {
              return [...prev, { callId: ev.call_id, tool: ev.tool, status: ev.status }];
            }
            const next = [...prev];
            next[idx] = { callId: ev.call_id, tool: ev.tool, status: ev.status };
            return next;
          });
        } else if (ev.type === "message.committed") {
          if (ev.message.role === "assistant") {
            setStreamingDelta("");
            setActiveTools([]);
          }
          setMessages((prev) => (prev.some((m) => m.id === ev.message.id) ? prev : [...prev, ev.message]));
        } else if (ev.type === "approval.requested") {
          onApprovalRequested({
            status: "approval_required",
            approval_id: ev.approval_id,
            action_hash: ev.action_hash,
            expires_at: ev.expires_at,
            summary: ev.summary,
            approval_url: ev.approval_url,
            method: ev.method,
          });
        } else if (ev.type === "error") {
          setError(ev.error);
        }
      },
      setConnected
    );
    socketRef.current = sock;
    void sock.connect();

    return () => {
      cancelled = true;
      sock.close();
      socketRef.current = null;
    };
  }, [workspaceId, activeSessionId, onApprovalRequested]);

  async function handleCreateSession(e: FormEvent) {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setError(null);
    try {
      const { session } = await api.createSession(workspaceId, {
        title: newTitle.trim(),
        mode: newMode,
        trigger_mode: newTrigger,
      });
      setSessions((prev) => [session, ...prev]);
      setActiveSessionId(session.id);
      setNewTitle("");
    } catch (err) {
      setError(err instanceof APIError ? err.message : "Failed to create session");
    }
  }

  function handleSend(e: FormEvent) {
    e.preventDefault();
    if (isViewer || !draft.trim() || !socketRef.current) return;
    setError(null);
    socketRef.current.sendMessage(draft.trim());
    setDraft("");
  }

  async function handleSpeak(text: string) {
    try {
      const blob = await api.speakAudio(text);
      const url = URL.createObjectURL(blob);
      const audio = new Audio(url);
      audio.onended = () => URL.revokeObjectURL(url);
      await audio.play();
    } catch {
      setError("TTS playback unavailable");
    }
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/40 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Session selector"
            value={activeSessionId ?? ""}
            onChange={(e) => setActiveSessionId(e.target.value || null)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
          >
            {sessions.length 	=== 0 && <option value="">No sessions yet</option>}
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.title} ({s.mode === "team_room" ? "Team" : "Solo"} · {s.trigger_mode})
              </option>
            ))}
          </select>

          {!isViewer && (
            <form onSubmit={handleCreateSession} className="flex items-center gap-1.5">
              <input
                type="text"
                placeholder="New room title…"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                className="w-36 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100"
              />
              <select
                aria-label="Session mode"
                value={newMode}
                onChange={(e) => setNewMode(e.target.value as "solo" | "team_room")}
                className="rounded-lg border border-slate-700 bg-slate-950 px-1.5 py-1 text-xs text-slate-300"
              >
                <option value="team_room">Team</option>
                <option value="solo">Solo</option>
              </select>
              <select
                aria-label="Trigger mode"
                value={newTrigger}
                onChange={(e) => setNewTrigger(e.target.value as "always" | "mention")}
                className="rounded-lg border border-slate-700 bg-slate-950 px-1.5 py-1 text-xs text-slate-300"
              >
                <option value="mention">@agent</option>
                <option value="always">Always</option>
              </select>
              <button
                type="submit"
                className="rounded-lg bg-emerald-500/20 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/30"
              >
                + Room
              </button>
            </form>
          )}
        </div>

        <div className="flex items-center gap-2 text-xs">
          <span className={`inline-block h-2 w-2 rounded-full ${connected ? "bg-emerald-400" : "bg-slate-600"}`} />
          <span className="text-slate-400">{connected ? "Live" : "Offline"}</span>
          {presence.map((m) => (
            <span
              key={m.user_id}
              className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200"
            >
              {m.display_name}
            </span>
          ))}
        </div>
      </div>

      {isViewer && (
        <div className="border-b border-amber-500/30 bg-amber-500/10 px-4 py-1.5 text-xs text-amber-200">
          Read-only Viewer mode — messaging and tool execution are disabled.
        </div>
      )}

      {error && (
        <div role="alert" className="mx-4 mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="flex-1 space-y-3 overflow-y-auto p-4">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`max-w-3xl rounded-xl border px-4 py-3 text-sm ${
              msg.role === "assistant"
                ? "border-emerald-500/25 bg-slate-900/90 text-slate-100"
                : "ml-auto border-slate-700 bg-slate-800/80 text-slate-100"
            }`}
          >
            <div className="mb-1 flex items-center justify-between gap-2 text-[11px] uppercase tracking-wider text-slate-400">
              <span>{msg.role === "assistant" ? "Hermes Agent" : msg.actor_user_id ?? "User"}</span>
              {msg.role === "assistant" && !isViewer && msg.content_text && (
                <button
                  type="button"
                  onClick={() => void handleSpeak(msg.content_text)}
                  className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-300 hover:border-slate-500"
                >
                  Speak
                </button>
              )}
            </div>
            {msg.tool_calls && msg.tool_calls.length > 0 && (
              <div className="mb-2 flex flex-wrap gap-1.5">
                {msg.tool_calls.map((tc, idx) => (
                  <span
                    key={String(tc.id ?? idx)}
                    className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
                  >
                    {String(tc.name ?? "tool")}
                  </span>
                ))}
              </div>
            )}
            <pre className="whitespace-pre-wrap font-sans leading-relaxed">{msg.content_text}</pre>
          </div>
        ))}
        {(streamingDelta || activeTools.length > 0) && (
          <div className="max-w-3xl rounded-xl border border-emerald-500/40 bg-slate-900/70 px-4 py-3 text-sm text-emerald-100">
            <div className="mb-1 text-[11px] uppercase tracking-wider text-emerald-400">Streaming…</div>
            {activeTools.length > 0 && (
              <div className="mb-2 flex flex-wrap gap-1.5">
                {activeTools.map((t) => (
                  <span
                    key={t.callId}
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                      t.status === "running"
                        ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                        : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    }`}
                  >
                    {t.tool} ({t.status})
                  </span>
                ))}
              </div>
            )}
            {streamingDelta && <pre className="whitespace-pre-wrap font-sans">{streamingDelta}</pre>}
          </div>
        )}
        {typingUsers.length > 0 && (
          <div className="text-xs italic text-slate-400">{typingUsers.join(", ")} typing…</div>
        )}
      </div>

      {!isViewer && activeSession && (
        <form onSubmit={handleSend} className="border-t border-slate-800 bg-slate-900/50 p-3">
          <div className="flex items-center gap-2">
            {activeSession.trigger_mode === "mention" && (
              <button
                type="button"
                onClick={() => setDraft((d) => (d.includes("@agent") ? d : `@agent ${d}`))}
                className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-2 text-xs font-mono text-emerald-300 hover:bg-emerald-500/20"
              >
                @agent
              </button>
            )}
            <VoiceControls
              disabled={!connected}
              onTranscript={(text) => setDraft((prev) => (prev ? `${prev} ${text}` : text))}
            />
            <input
              type="text"
              value={draft}
              onChange={(e) => {
                setDraft(e.target.value);
                socketRef.current?.sendTyping(Boolean(e.target.value));
              }}
              placeholder={
                activeSession.trigger_mode === "mention"
                  ? "Chat with teammates or include @agent to invoke Hermes…"
                  : "Send a prompt to Hermes…"
              }
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => socketRef.current?.interrupt()}
              className="rounded-lg border border-slate-700 px-2.5 py-2 text-xs text-slate-300 hover:border-amber-500/60"
            >
              Stop
            </button>
            <button
              type="submit"
              disabled={!connected || !draft.trim()}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
            >
              Send
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
