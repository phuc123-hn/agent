"""guard/failsafe.py - Fail-safe wrapper with explicit Ctx."""
from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable

from guard.api import Verdict
from guard.log import write_event
from guard.types import Decision, build_event, hash_session

LOG_WRITE_FAILURES = 0
_COUNTER_LOCK = threading.Lock()


@dataclass(frozen=True)
class Ctx:
    profile: str
    stage: str
    session_id: str
    msg_len: int


def _handoff(ctx: Ctx, t0: float) -> Verdict:
    global LOG_WRITE_FAILURES
    try:
        try:
            s_hash = hash_session(ctx.session_id)
        except Exception:
            s_hash = "hash_error"
        ev = build_event(
            profile=ctx.profile, stage=ctx.stage, decision=Decision.HANDOFF,
            reason_code=None, family=None, msg_len=ctx.msg_len,
            latency_ms=float(max(0.0, (time.perf_counter() - t0) * 1000.0)),
            session_hash=s_hash,
        )
        write_event(ev)
    except Exception:
        with _COUNTER_LOCK:
            LOG_WRITE_FAILURES += 1
        print("GUARD_FAILSAFE_LOG_ERROR", file=sys.stderr)
    return Verdict(decision=Decision.HANDOFF, reason_code=None, family=None)


def guarded(fn: Callable[[], Verdict], ctx: Ctx) -> Verdict:
    """Run zero-arg fn(); catch Exception (never BaseException) and return handoff."""
    t0 = time.perf_counter()
    try:
        res = fn()
        if isinstance(res, Verdict):
            return res
    except Exception:
        pass
    return _handoff(ctx, t0)
