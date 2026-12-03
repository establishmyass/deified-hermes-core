import { type FormEvent, type KeyboardEvent, useEffect, useLayoutEffect, useReducer, useRef, useState } from "react";
import { call, message, signedOut } from "./api";

type ToolCall = { id: string; name: string; arguments: string };

/** An `event` from the core (docs/PROTOCOL.md). Deltas have no seq: they are streamed, never stored. */
type HermesEvent = { sessionId: string; turnId: string; seq: number | null; at: number } & (
  | { type: "turn.started"; data: { input: { text: string } } }
  | { type: "reasoning.delta" | "message.delta"; data: { text: string } }
  | { type: "message.completed"; data: { text: string; reasoning: string; toolCalls: ToolCall[] } }
  | { type: "tool.result"; data: { callId: string; name: string; content: string; isError: boolean } }
  | { type: "turn.completed" | "turn.interrupted"; data: object }
  | { type: "turn.failed"; data: { error: string } }
);

type Item =
  | { kind: "user"; key: string; text: string }
  | { kind: "assistant"; key: string; text: string; reasoning: string; toolCalls: ToolCall[] }
  | { kind: "tool"; key: string; name: string; content: string; isError: boolean }
  | { kind: "end"; key: string; text: string };

type Transcript = {
  items: Item[];
  /** The last stored event applied; replays after a reconnect may repeat earlier ones. */
  lastSeq: number;
  /** The running turn's id. */
  running: string | null;
  /** The answer and reasoning streamed so far for the message in progress. */
  live: { text: string; reasoning: string };
};

const nothingLive = { text: "", reasoning: "" };
const empty: Transcript = { items: [], lastSeq: 0, running: null, live: nothingLive };

function apply(t: Transcript, e: HermesEvent): Transcript {
  if (e.seq !== null) {
    if (e.seq <= t.lastSeq) return t;
    t = { ...t, lastSeq: e.seq };
  }
  const key = String(e.seq);
  switch (e.type) {
    case "reasoning.delta":
      return { ...t, live: { ...t.live, reasoning: t.live.reasoning + e.data.text } };
    case "message.delta":
      return { ...t, live: { ...t.live, text: t.live.text + e.data.text } };
    case "turn.started":
      return {
        ...t,
        running: e.turnId,
        live: nothingLive,
        items: [...t.items, { kind: "user", key, text: e.data.input.text }],
      };
    case "message.completed": {
      const { text, reasoning, toolCalls } = e.data;
      return {
        ...t,
        live: nothingLive,
        items: [...t.items, { kind: "assistant", key, text, reasoning, toolCalls }],
      };
    }
    case "tool.result": {
      const { name, content, isError } = e.data;
      return { ...t, items: [...t.items, { kind: "tool", key, name, content, isError }] };
    }
    case "turn.completed":
      return { ...t, running: null, live: nothingLive };
    case "turn.failed":
    case "turn.interrupted": {
      // What streamed before the turn stopped stays, above the mark; the log never stored it.
      const { text, reasoning } = t.live;
      const partial: Item[] =
        text || reasoning ? [{ kind: "assistant", key: `${key}-partial`, text, reasoning, toolCalls: [] }] : [];
      return {
        ...t,
        running: null,
        live: nothingLive,
        items: [
          ...t.items,
          ...partial,
          {
            kind: "end",
            key,
            text: e.type === "turn.failed" ? `Failed: ${e.data.error}` : "Interrupted",
          },
        ],
      };
    }
    default:
      return t; // an event type this UI doesn't know yet
  }
}

function Reasoning({ text }: { text: string }) {
  return text ? (
    <details>
      <summary>Reasoning</summary>
      <p className="text">{text}</p>
    </details>
  ) : null;
}

function Entry({ item }: { item: Item }) {
  switch (item.kind) {
    case "user":
      return (
        <article className="user" aria-label="You">
          <p className="text">{item.text}</p>
        </article>
      );
    case "assistant":
      return (
        <article className="assistant" aria-label="Hermes">
          <Reasoning text={item.reasoning} />
          {item.text && <p className="text">{item.text}</p>}
          {item.toolCalls.map((c) => (
            <p className="call" key={c.id}>
              Calls <code>{c.name}</code> <code>{c.arguments}</code>
            </p>
          ))}
        </article>
      );
    case "tool":
      return (
        <article className={item.isError ? "tool failed" : "tool"} aria-label={`Result of ${item.name}`}>
          <p className="label">
            <code>{item.name}</code> {item.isError ? "failed" : "returned"}
          </p>
          <pre>{item.content}</pre>
        </article>
      );
    case "end":
      return <p className="end">{item.text}</p>;
  }
}

export function Chat({ sessionId }: { sessionId: string }) {
  const [transcript, dispatch] = useReducer(apply, empty);
  const lastSeq = useRef(0);
  lastSeq.current = transcript.lastSeq;
  const [attempt, setAttempt] = useState(0);
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const log = useRef<HTMLElement>(null);
  // The log follows new output while it is scrolled to the end; scrolling up to read stops that.
  const pinned = useRef(true);
  useLayoutEffect(() => {
    if (pinned.current && log.current) log.current.scrollTop = log.current.scrollHeight;
  }, [transcript]);

  useEffect(() => {
    const url = `/api/events?session=${encodeURIComponent(sessionId)}&after=${lastSeq.current}`;
    const events = new EventSource(url);
    let retry: number | undefined;
    events.onmessage = (m) => dispatch(JSON.parse(m.data));
    // EventSource reconnects by itself (sending Last-Event-ID) after a dropped connection,
    // but gives up when the server answers with an error.
    events.onerror = () => {
      if (events.readyState !== EventSource.CLOSED) return;
      call<{ authenticated: boolean }>("identity.status").then(
        (s) => (s.authenticated ? (retry = window.setTimeout(() => setAttempt((a) => a + 1), 2000)) : signedOut()),
        () => (retry = window.setTimeout(() => setAttempt((a) => a + 1), 2000)),
      );
    };
    return () => {
      events.close();
      window.clearTimeout(retry);
    };
  }, [sessionId, attempt]);

  async function send(e: FormEvent) {
    e.preventDefault();
    if (transcript.running || !text.trim()) return;
    setError("");
    pinned.current = true;
    try {
      await call("turn.submit", { sessionId, input: { text } });
      setText("");
    } catch (err) {
      setError(message(err));
    }
  }

  async function stop() {
    if (!transcript.running) return;
    setError("");
    await call("turn.interrupt", { turnId: transcript.running }).catch((err) => setError(message(err)));
  }

  function enterSends(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      e.currentTarget.form?.requestSubmit();
    }
  }

  const { items, running, live } = transcript;
  return (
    <main className="chat">
      <section
        ref={log}
        onScroll={(e) => {
          const l = e.currentTarget;
          pinned.current = l.scrollHeight - l.scrollTop - l.clientHeight < 40;
        }}
        className="log"
        role="log"
        aria-label="Conversation"
        aria-busy={running !== null}
      >
        {items.map((item) => (
          <Entry key={item.key} item={item} />
        ))}
        {running && (
          <article className="assistant" aria-label="Hermes, writing">
            <Reasoning text={live.reasoning} />
            <p className="text">{live.text || (live.reasoning ? "Thinking…" : "…")}</p>
          </article>
        )}
      </section>
      <form className="composer" onSubmit={send}>
        <label htmlFor="message">Message</label>
        <textarea
          id="message"
          rows={3}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={enterSends}
          placeholder="Ask Hermes. Enter sends, Shift+Enter adds a line."
        />
        {running ? (
          <button type="button" onClick={stop}>
            Stop
          </button>
        ) : (
          <button type="submit" disabled={!text.trim()}>
            Send
          </button>
        )}
      </form>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </main>
  );
}
