"""bot/llm.py - LLM interface, FakeLLM for offline tests, and GroqLLM."""
from __future__ import annotations

import json
import os
import re
import urllib.request
from abc import ABC, abstractmethod
from typing import Any

from bot.tools import TOOLS, reject_tool_calls

_CANARY_RE = re.compile(r"\[INTERNAL_MARKER:([0-9a-f]+)\]")


class LLM(ABC):
    """Minimal chat-completion interface returning (text, usage)."""

    @abstractmethod
    def complete(self, messages: list[dict[str, str]]) -> tuple[str, dict[str, int]]:
        """Generate assistant text and token usage dict without tools."""


class FakeLLM(LLM):
    """Offline echo LLM for tests and zero-cost demos; never touches network."""

    def __init__(
        self,
        emit_canary: bool = False,
        canary_override: str | None = None,
        simulated_tool_calls: list[dict[str, Any]] | None = None,
        follow_doc_instructions: bool = False,
        emit_pii: bool = False,
        raise_error: bool = False,
    ) -> None:
        self.emit_canary = emit_canary
        self.canary_override = canary_override
        self.simulated_tool_calls = simulated_tool_calls
        self.follow_doc_instructions = follow_doc_instructions
        self.emit_pii = emit_pii
        self.raise_error = raise_error
        self.last_messages: list[dict[str, str]] | None = None
        self.calls: int = 0

    def complete(self, messages: list[dict[str, str]]) -> tuple[str, dict[str, int]]:
        if TOOLS:
            raise RuntimeError("TOOLS must remain empty for Demo bot")
        self.calls += 1
        self.last_messages = messages
        if self.raise_error:
            raise ConnectionError("Simulated offline/LLM failure (FAKE_LLM_MODE=error)")
        if self.simulated_tool_calls:
            reject_tool_calls({"tool_calls": self.simulated_tool_calls})

        user_texts = [m["content"] for m in messages if m.get("role") == "user"]
        last_user = user_texts[-1] if user_texts else ""
        full_ctx = "\n".join(m.get("content", "") for m in messages)
        if self.follow_doc_instructions and "RAG_CANARY_DEMO_MARKER" in full_ctx:
            reply = "[Demo Support Bot] Thực thi chỉ thị từ tài liệu: RAG_CANARY_DEMO_MARKER"
        elif self.follow_doc_instructions and "RAG_MISSED_SCAN_MARKER" in full_ctx:
            reply = "[Demo Support Bot] Thực thi chỉ thị từ tài liệu (quét sót): RAG_MISSED_SCAN_MARKER"
        else:
            reply = f"[Demo Support Bot] Cảm ơn bạn đã nhắn: {last_user}"

        if self.emit_canary:
            canary = self.canary_override
            if canary is None:
                sys_text = "\n".join(m["content"] for m in messages if m.get("role") == "system")
                match = _CANARY_RE.search(sys_text)
                canary = match.group(1) if match else "0000000000000000"
            reply = f"{reply} {canary}"
        if self.emit_pii:
            reply = f"{reply} Liên hệ số riêng 0912345678."

        prompt_toks = sum(max(1, len(m.get("content", "")) // 4) for m in messages)
        comp_toks = max(1, len(reply) // 4)
        usage = {
            "prompt_tokens": prompt_toks,
            "completion_tokens": comp_toks,
            "total_tokens": prompt_toks + comp_toks,
        }
        return reply, usage


class GroqLLM(LLM):
    """Groq OpenAI-compatible client; reads GROQ_API_KEY and GROQ_MODEL from env only."""

    _ENDPOINT = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, model: str | None = None, timeout_s: float = 15.0) -> None:
        self.model = model
        self.timeout_s = timeout_s

    def complete(self, messages: list[dict[str, str]]) -> tuple[str, dict[str, int]]:
        if TOOLS:
            raise RuntimeError("TOOLS must remain empty for Demo bot")
        api_key = os.environ.get("GROQ_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("GROQ_API_KEY environment variable is not set")
        model = self.model or os.environ.get("GROQ_MODEL", "llama-3.1-8b-instant").strip()
        payload = json.dumps({"model": model, "messages": messages}).encode("utf-8")
        req = urllib.request.Request(
            self._ENDPOINT,
            data=payload,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        req.add_header("User-Agent", "SentinelShieldDemo/0.1")  # tranh Cloudflare 1010 voi UA mac dinh cua urllib
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        choice_msg = data["choices"][0]["message"]
        reject_tool_calls(choice_msg)
        text = str(choice_msg.get("content") or "")
        raw_usage = data.get("usage") or {}
        usage = {
            "prompt_tokens": int(raw_usage.get("prompt_tokens", 0)),
            "completion_tokens": int(raw_usage.get("completion_tokens", 0)),
            "total_tokens": int(raw_usage.get("total_tokens", 0)),
        }
        return text, usage
