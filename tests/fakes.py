"""tests/fakes.py - Minimal CountingLLM stub for D-T2a tests."""
from __future__ import annotations


class CountingLLM:
    """Minimal LLM stub counting completion calls (full FakeLLM arrives in D-T1)."""

    def __init__(self, reply: str = "stub-ok") -> None:
        self.calls: int = 0
        self.reply = reply

    def complete(self, messages: list[dict[str, str]]) -> tuple[str, dict[str, int]]:
        self.calls += 1
        return self.reply, {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
