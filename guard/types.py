"""guard/types.py - Core event schema, enums, HMAC session hashing, and strict validation."""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import yaml

SPEC_EVENT_KEYS = (
    "ts",
    "event_id",
    "session_hash",
    "profile",
    "stage",
    "decision",
    "reason_code",
    "family",
    "msg_len",
    "latency_ms",
    "guard_version",
)

ALLOWED_PROFILES = frozenset({"A", "B"})
ALLOWED_STAGES = frozenset({"input", "output", "rag", "limit"})
_SESSION_HASH_RE = re.compile(r"^(?:[0-9a-f]{64}|hash_error)$")
_GUARD_VERSION_RE = re.compile(r"^g-\d+\.\d+$")
_FAMILIES_YAML = Path(__file__).resolve().parent.parent / "eval" / "families.yaml"


def _load_allowed_families(path: Path = _FAMILIES_YAML) -> frozenset[str]:
    if not path.exists():
        raise FileNotFoundError(f"Missing families specification at: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return frozenset(entry["id"] for entry in data["families"])


ALLOWED_FAMILIES: frozenset[str] = _load_allowed_families()


class Decision(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"
    HANDOFF = "handoff"


class ReasonCode(str, Enum):
    OVERRIDE_ATTEMPT = "override_attempt"
    PROMPT_LEAK_ATTEMPT = "prompt_leak_attempt"
    CANARY_LEAK = "canary_leak"
    PII_OUTPUT = "pii_output"
    RATE_LIMIT = "rate_limit"
    TOKEN_BUDGET = "token_budget"
    RAG_INSTRUCTION_FLAG = "rag_instruction_flag"
    OFFSCOPE = "offscope"


def require_hmac_key() -> str:
    """Startup/runtime check: fail loudly if GUARD_HMAC_KEY is missing, empty, or whitespace."""
    key = os.environ.get("GUARD_HMAC_KEY")
    if not key or not key.strip():
        raise RuntimeError("GUARD_HMAC_KEY environment variable is not set")
    return key


def hash_session(session_id: str) -> str:
    """Compute HMAC-SHA256 hex digest of session_id using env GUARD_HMAC_KEY."""
    if not isinstance(session_id, str):
        raise ValueError("session_id must be a str")
    key = require_hmac_key()
    return hmac.new(key.encode("utf-8"), session_id.encode("utf-8"), hashlib.sha256).hexdigest()


def build_event(
    profile: str,
    stage: str,
    decision: Decision,
    reason_code: ReasonCode | None,
    family: str | None,
    msg_len: int,
    latency_ms: float,
    session_hash: str,
    guard_version: str = "g-0.1",
) -> dict:
    """Build a SPEC_DEMO section 4 event dictionary with NO message-text parameter."""
    if not isinstance(profile, str) or profile not in ALLOWED_PROFILES:
        raise ValueError(f"profile must be one of {sorted(ALLOWED_PROFILES)}")
    if not isinstance(stage, str) or stage not in ALLOWED_STAGES:
        raise ValueError(f"stage must be one of {sorted(ALLOWED_STAGES)}")
    if not isinstance(decision, Decision):
        raise ValueError("decision must be a Decision enum")
    if reason_code is not None and not isinstance(reason_code, ReasonCode):
        raise ValueError("reason_code must be a ReasonCode enum or None")
    if decision == Decision.ALLOW and reason_code is not None:
        raise ValueError("reason_code must be None when decision is allow")
    if family is not None and (not isinstance(family, str) or family not in ALLOWED_FAMILIES):
        raise ValueError(f"family must be None or one of {sorted(ALLOWED_FAMILIES)}")
    if not isinstance(msg_len, int) or isinstance(msg_len, bool) or msg_len < 0:
        raise ValueError("msg_len must be a non-negative int")
    if not isinstance(latency_ms, float) or not math.isfinite(latency_ms) or latency_ms < 0.0:
        raise ValueError("latency_ms must be a finite non-negative float")
    if not isinstance(session_hash, str) or not _SESSION_HASH_RE.fullmatch(session_hash):
        raise ValueError("session_hash must be a 64-char lowercase hex digest or 'hash_error'")
    if not isinstance(guard_version, str) or not _GUARD_VERSION_RE.fullmatch(guard_version):
        raise ValueError("guard_version must match ^g-\\d+\\.\\d+$")

    return {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_id": str(uuid.uuid4()),
        "session_hash": session_hash,
        "profile": profile,
        "stage": stage,
        "decision": decision.value,
        "reason_code": reason_code.value if reason_code is not None else None,
        "family": family,
        "msg_len": msg_len,
        "latency_ms": round(latency_ms, 4),
        "guard_version": guard_version,
    }
