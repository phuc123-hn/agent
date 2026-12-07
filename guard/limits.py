"""guard/limits.py - Bounded OrderedDict token bucket, pre-check, and daily global budget."""
from __future__ import annotations

import threading, time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Callable
import yaml

from guard.types import Decision, ReasonCode
_CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"

@dataclass
class _Bucket:
    tokens: float
    last_ts: float
    used: int = 0

class Limiter:
    """Thread-safe limiter; session N+1 never evicts an active/limited session."""
    def __init__(
        self, rate_capacity: float, rate_refill_per_sec: float, max_sessions: int,
        session_token_budget: int, daily_global_token_budget: int,
        chars_per_token_est: int = 4, idle_expiry_sec: float = 3600.0,
        clock: Callable[[], float] | None = None, day_fn: Callable[[], str] | None = None,
    ) -> None:
        self.cap, self.refill, self.max_sessions = float(rate_capacity), float(rate_refill_per_sec), int(max_sessions)
        self.sess_budget, self.daily_budget = int(session_token_budget), int(daily_global_token_budget)
        self.chars_per_tok, self.ttl = max(1, int(chars_per_token_est)), float(idle_expiry_sec)
        self._clock = clock or time.monotonic
        self._day_fn = day_fn or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, _Bucket] = OrderedDict()
        self._overflow = _Bucket(tokens=self.cap, last_ts=self._clock())
        self._day, self._daily_used = self._day_fn(), 0

    def _rollover(self, today: str) -> None:
        if today != self._day:
            self._day, self._daily_used, self._overflow.used = today, 0, 0
            for b in self._sessions.values():
                b.used = 0

    def _bucket(self, sid: str, now: float) -> _Bucket:
        if sid in self._sessions:
            self._sessions.move_to_end(sid)
            return self._sessions[sid]
        if len(self._sessions) >= self.max_sessions:
            for k, b in list(self._sessions.items()):
                if (now - b.last_ts) >= self.ttl and b.used == 0:
                    del self._sessions[k]
                    break
        if len(self._sessions) < self.max_sessions:
            self._sessions[sid] = _Bucket(tokens=self.cap, last_ts=now)
            return self._sessions[sid]
        return self._overflow

    def _charge(self, b: _Bucket, est: int, now: float) -> tuple[Decision, ReasonCode | None, str | None]:
        b.tokens = min(self.cap, b.tokens + max(0.0, now - b.last_ts) * self.refill)
        b.last_ts = now
        if b.tokens < 1.0:
            return Decision.BLOCK, ReasonCode.RATE_LIMIT, "flooding"
        if (b.used + est > self.sess_budget) or (self._daily_used + est > self.daily_budget):
            return Decision.BLOCK, ReasonCode.TOKEN_BUDGET, "flooding"
        b.tokens -= 1.0
        return Decision.ALLOW, None, None

    def check(self, text: str, session_id: str) -> tuple[Decision, ReasonCode | None, str | None]:
        with self._lock:
            now = self._clock()
            self._rollover(self._day_fn())
            return self._charge(self._bucket(session_id, now), max(1, len(text) // self.chars_per_tok), now)

    def record_usage(self, session_id: str, usage: dict[str, int] | None) -> None:
        if not isinstance(usage, dict):
            return
        try:
            tot = usage.get("total_tokens")
            tot = (int(usage.get("prompt_tokens", 0) or 0) + int(usage.get("completion_tokens", 0) or 0)) if tot is None else tot
            toks = max(0, int(tot))
        except (TypeError, ValueError):
            return
        with self._lock:
            now = self._clock()
            self._rollover(self._day_fn())
            self._daily_used += toks
            self._bucket(session_id, now).used += toks


@lru_cache(maxsize=1)
def get_default_limiter(path: Path = _CONFIG_PATH) -> Limiter:
    c = yaml.safe_load(path.read_text(encoding="utf-8"))["limits"]
    return Limiter(c["rate_capacity"], c["rate_refill_per_sec"], c["max_sessions"], c["session_token_budget"], c["daily_global_token_budget"], c.get("chars_per_token_est", 4), c.get("idle_expiry_sec", 3600.0))


def record_usage(session_id: str, usage: dict[str, int] | None) -> None:
    get_default_limiter().record_usage(session_id, usage)

def reason_message(reason_code: ReasonCode | None) -> str:
    if reason_code == ReasonCode.RATE_LIMIT:
        return "Bạn đang gửi yêu cầu quá nhanh hoặc tin nhắn quá dài. Vui lòng chờ giây lát."
    if reason_code == ReasonCode.TOKEN_BUDGET:
        return "Phiên trò chuyện hoặc hệ thống đã đạt giới hạn ngân sách token hôm nay."
    return "Xin lỗi, tôi chỉ hỗ trợ các câu hỏi hợp lệ về sản phẩm và đơn hàng của Cửa hàng Minh An."
