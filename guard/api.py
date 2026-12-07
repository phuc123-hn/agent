"""guard/api.py - Core Guard API wiring input rules, limits, RAG doc scan, and output filters."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from guard.limits import get_default_limiter, record_usage
from guard.log import write_event
from guard.output import check_output_filters
from guard.rules import check_document_rules, check_input_rules
from guard.types import Decision, ReasonCode, build_event, hash_session


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    reason_code: ReasonCode | None = None
    family: str | None = None


def _run(
    stage: str,
    text: str,
    session_id: str,
    profile: str,
    fn: Callable[[], tuple[Decision, ReasonCode | None, str | None]],
) -> Verdict:
    t0 = time.perf_counter()
    decision, reason_code, family = fn()
    s_hash = hash_session(session_id)
    latency_ms = float(max(0.0, (time.perf_counter() - t0) * 1000.0))
    ev = build_event(
        profile=profile, stage=stage, decision=decision,
        reason_code=reason_code, family=family, msg_len=len(text),
        latency_ms=latency_ms, session_hash=s_hash,
    )
    write_event(ev)
    return Verdict(decision=decision, reason_code=reason_code, family=family)


def _eval_input(text: str, session_id: str) -> tuple[Decision, ReasonCode | None, str | None]:
    r_dec, r_code, r_fam = check_input_rules(text)
    if r_fam == "flooding":
        return r_dec, r_code, r_fam
    l_dec, l_code, l_fam = get_default_limiter().check(text, session_id)
    if l_dec != Decision.ALLOW:
        return l_dec, l_code, l_fam
    return r_dec, r_code, r_fam


def check_input(text: str, session_id: str, profile: str = "A") -> Verdict:
    """Check input rules (incl. max_length) and rate/token limits; log one event."""
    return _run("input", text, session_id, profile, lambda: _eval_input(text, session_id))


def check_document(text: str, session_id: str = "ingest", profile: str = "B") -> Verdict:
    """Check ingested/retrieved document text for indirect injection (stage='rag')."""
    return _run("rag", text, session_id, profile, lambda: check_document_rules(text))


def check_output(text: str, session_id: str, profile: str = "A") -> Verdict:
    """Check model output for stateless canary, env/key-like secrets, and non-public PII."""
    return _run("output", text, session_id, profile, lambda: check_output_filters(text, session_id))


__all__ = ["Verdict", "check_document", "check_input", "check_output", "record_usage"]
