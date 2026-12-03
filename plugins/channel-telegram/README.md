# Telegram Channel Adapter (`deify.channel-telegram`)

Optional `tier: isolated` Telegram chat-channel plugin.

- Registers `telegram_send_message`, webhook route `/api/plugins/deify.channel-telegram/webhook`, `channel.outbound` hook, and a declarative settings UI slot.
- Receives only its approved `PLUGIN_TELEGRAM_BOT_TOKEN` secret.
