import { api } from "./client";
import type { WSEvent } from "./types";

export class RoomSocket {
  private ws: WebSocket | null = null;
  private closed = false;
  private retryMs = 1000;
  private reconnectTimer: number | null = null;
  private workspaceId: string;
  private sessionId: string;
  private onEvent: (ev: WSEvent) => void;
  private onStatus: (connected: boolean) => void;

  constructor(
    workspaceId: string,
    sessionId: string,
    onEvent: (ev: WSEvent) => void,
    onStatus: (connected: boolean) => void
  ) {
    this.workspaceId = workspaceId;
    this.sessionId = sessionId;
    this.onEvent = onEvent;
    this.onStatus = onStatus;
  }

  async connect(): Promise<void> {
    if (this.closed) return;
    try {
      const { ticket } = await api.mintWsTicket(this.workspaceId, this.sessionId);
      if (this.closed) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${proto}//${window.location.host}/api/ws?ticket=${encodeURIComponent(ticket)}`;
      const sock = new WebSocket(url);
      this.ws = sock;

      sock.onopen = () => {
        this.retryMs = 1000;
        this.onStatus(true);
      };
      sock.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(String(msg.data)) as WSEvent;
          this.onEvent(parsed);
        } catch {
          // Ignore malformed server frame
        }
      };
      sock.onclose = () => {
        this.onStatus(false);
        if (!this.closed) {
          this.reconnectTimer = window.setTimeout(() => {
            this.retryMs = Math.min(this.retryMs * 2, 15000);
            void this.connect();
          }, this.retryMs);
        }
      };
    } catch {
      this.onStatus(false);
    }
  }

  sendMessage(content: string): void {
    this.send({ type: "message.send", content });
  }

  sendTyping(typing: boolean): void {
    this.send({ type: "room.typing", typing });
  }

  interrupt(): void {
    this.send({ type: "turn.interrupt" });
  }

  private send(payload: Record<string, unknown>): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(payload));
    }
  }

  close(): void {
    this.closed = true;
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
    }
    this.ws?.close();
    this.ws = null;
  }
}
