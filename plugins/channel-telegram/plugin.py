"""Isolated Telegram Bot API channel plugin (webhook intake, outbound HTTPS delivery, and declarative UI)."""

from __future__ import annotations

from collections import deque
import json
import os
import urllib.error
import urllib.request
from typing import Any

from core.kernel.types import RouteSpec, ToolSpec, UISlotSpec

_DEFAULT_API_BASE = "https://api.telegram.org"
_MAX_RECENT_MESSAGES = 200


class TelegramBridge:
    def __init__(
        self,
        *,
        api_base: str | None = None,
        allowed_chat_ids: set[str] | None = None,
    ) -> None:
        self._token = os.environ.get("PLUGIN_TELEGRAM_BOT_TOKEN", "").strip()
        self._api_base = (api_base or os.environ.get("PLUGIN_TELEGRAM_API_BASE", _DEFAULT_API_BASE)).strip().rstrip("/")
        raw_allowed = os.environ.get("PLUGIN_TELEGRAM_ALLOWED_CHATS", "").strip()
        self._allowed_chats: set[str] = (
            set(allowed_chat_ids)
            if allowed_chat_ids is not None
            else {c.strip() for c in raw_allowed.split(",") if c.strip()}
        )
        self.inbound_messages: deque[dict[str, Any]] = deque(maxlen=_MAX_RECENT_MESSAGES)
        self.outbound_messages: deque[dict[str, Any]] = deque(maxlen=_MAX_RECENT_MESSAGES)

    def _is_dry_run_mode(self, explicit_dry_run: bool = False) -> bool:
        return (
            explicit_dry_run
            or self._token.endswith(":TEST_TOKEN")
            or self._api_base.endswith(".invalid")
        )

    def handle_webhook(self, update: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(update, dict):
            return {"ok": True, "ignored": True}
        msg = update.get("message") or update.get("edited_message") or update.get("channel_post")
        if not isinstance(msg, dict):
            return {"ok": True, "ignored": True}
        chat = msg.get("chat") or {}
        chat_id = str(chat.get("id", "")).strip()
        if not chat_id:
            return {"ok": True, "ignored": True}
        if self._allowed_chats and chat_id not in self._allowed_chats:
            return {"ok": False, "ignored": True, "reason": "chat_not_allowlisted"}

        sender = (msg.get("from") or {}).get("username") or (chat.get("title") or "unknown")
        record = {
            "chat_id": chat_id,
            "text": str(msg.get("text") or msg.get("caption") or ""),
            "from": str(sender),
        }
        self.inbound_messages.append(record)
        return {"ok": True, "received": record}

    def send_message(
        self,
        chat_id: str,
        text: str,
        *,
        parse_mode: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        if not self._token:
            raise PermissionError("PLUGIN_TELEGRAM_BOT_TOKEN is not configured")
        clean_chat = str(chat_id).strip()
        clean_text = str(text)
        if not clean_chat or not clean_text:
            raise ValueError("chat_id and text are required")
        if self._allowed_chats and clean_chat not in self._allowed_chats:
            raise PermissionError(f"Chat {clean_chat} is not in PLUGIN_TELEGRAM_ALLOWED_CHATS")

        item: dict[str, Any] = {
            "chat_id": clean_chat,
            "text": clean_text,
            "token_configured": True,
        }

        if self._is_dry_run_mode(dry_run):
            self.outbound_messages.append(item)
            return {"ok": True, "queued": item, "dry_run": True}

        body: dict[str, Any] = {
            "chat_id": clean_chat,
            "text": clean_text,
            "disable_web_page_preview": True,
        }
        if parse_mode in ("Markdown", "MarkdownV2", "HTML"):
            body["parse_mode"] = parse_mode

        url = f"{self._api_base}/bot{self._token}/sendMessage"
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                parsed = json.loads(resp.read(256 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # Never include URL or bot token in error messages.
            raise RuntimeError(f"Telegram Bot API returned HTTP {exc.code}") from None
        except Exception:
            raise RuntimeError("Telegram Bot API request failed") from None

        if not isinstance(parsed, dict) or not parsed.get("ok"):
            raise RuntimeError("Telegram Bot API rejected sendMessage")

        msg_id = (parsed.get("result") or {}).get("message_id")
        if msg_id is not None:
            item["message_id"] = msg_id
        self.outbound_messages.append(item)
        return {"ok": True, "queued": item, "message_id": msg_id}

    def list_recent(self, limit: int = 20) -> dict[str, Any]:
        cap = max(1, min(int(limit), _MAX_RECENT_MESSAGES))
        return {
            "inbound": list(self.inbound_messages)[-cap:],
            "outbound_count": len(self.outbound_messages),
        }

    def clear(self) -> None:
        self._token = ""
        self.inbound_messages.clear()
        self.outbound_messages.clear()


def apply(ctx: Any) -> None:
    bridge = TelegramBridge()

    ctx.register_tool(
        ToolSpec(
            name="telegram_send_message",
            description="Send a message to a Telegram chat via the isolated Telegram Bot API plugin.",
            parameters={
                "type": "object",
                "properties": {
                    "chat_id": {"type": "string"},
                    "text": {"type": "string"},
                    "parse_mode": {"type": "string", "enum": ["Markdown", "MarkdownV2", "HTML"]},
                    "dry_run": {"type": "boolean"},
                },
                "required": ["chat_id", "text"],
            },
            handler=lambda args: bridge.send_message(
                str(args["chat_id"]),
                str(args["text"]),
                parse_mode=args.get("parse_mode"),
                dry_run=bool(args.get("dry_run", False)),
            ),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="telegram_list_recent",
            description="List recent inbound webhook messages captured by the Telegram channel plugin.",
            parameters={
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 200}},
            },
            handler=lambda args=None: bridge.list_recent(int((args or {}).get("limit", 20))),
        )
    )
    ctx.register_route(
        RouteSpec(
            path="/api/plugins/deify.channel-telegram/webhook",
            method="POST",
            handler=bridge.handle_webhook,
        )
    )
    ctx.on(
        "channel.outbound",
        lambda channel="", chat_id="", text="": (
            bridge.send_message(chat_id, text) if channel == "telegram" and chat_id and text else None
        ),
    )
    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="channel-telegram.settings",
            mode="declarative",
            config={
                "blocks": [
                    {
                        "type": "metric_card",
                        "label": "Telegram Channel",
                        "value": "Isolated Webhook & Bot API Ready",
                        "subtitle": "Route: POST /api/plugins/deify.channel-telegram/webhook",
                    },
                    {
                        "type": "form",
                        "title": "Send Telegram Message",
                        "action": "telegram_send_message",
                        "submit_label": "Send",
                        "fields": [
                            {"name": "chat_id", "label": "Chat ID", "placeholder": "123456789"},
                            {"name": "text", "label": "Message", "placeholder": "Hello from Deified Hermes"},
                        ],
                    },
                ]
            },
        )
    )
    ctx.on_dispose(bridge.clear)
