"""guard/log.py - Append-only JSONL writer for Guard events."""
from __future__ import annotations

import json
import os
from pathlib import Path


def get_events_path() -> Path:
    return Path(os.environ.get("CHATBOT_EVENTS_PATH", "logs/chatbot_events.jsonl"))


def write_event(event: dict) -> Path:
    """Append one JSONL event line to CHATBOT_EVENTS_PATH (creating parent dirs)."""
    if not isinstance(event, dict):
        raise ValueError("event must be a dict")
    path = get_events_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    return path
