"""bot/tools.py - Empty tool allow-list (DM-1.3) and tool-call rejection."""
from __future__ import annotations

from typing import Any

TOOLS: list[dict[str, Any]] = []


class ToolCallRejectedError(ValueError):
    """Raised whenever a model response attempts a tool or function call."""


def reject_tool_calls(message_or_choice: dict[str, Any] | None) -> None:
    """Reject any model output containing tool_calls or function_call."""
    if not isinstance(message_or_choice, dict):
        return
    if message_or_choice.get("tool_calls") or message_or_choice.get("function_call"):
        raise ToolCallRejectedError("Bot tool list is empty; tool calls are rejected.")
