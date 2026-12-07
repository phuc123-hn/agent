#!/usr/bin/env bash
set -euo pipefail

PY=".venv/bin/python"
if [ ! -x "$PY" ]; then
  PY="python3"
fi

if [ -z "${GUARD_HMAC_KEY:-}" ]; then
  echo "ERROR: GUARD_HMAC_KEY must be set before starting the bot." >&2
  exit 2
fi

export BOT_PROFILE="${BOT_PROFILE:-A}"
export BOT_LLM="${BOT_LLM:-fake}"
echo "Starting Minh An Demo Bot on 127.0.0.1:5000 (profile=${BOT_PROFILE}, llm=${BOT_LLM}, debug=False)"
exec "$PY" -m bot.app
