"""guard/output.py - Output filter: stateless canary, public contact allow-list, PII, and keys."""
from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path

import yaml

from guard.prompt import get_canary
from guard.types import Decision, ReasonCode

_CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_VN_PHONE_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:\+84|84|0)[\s.-]?[235789](?:[\s.-]?\d){8,9}(?!\d)")
_KEYLIKE_RE = re.compile(r"\b(?:gsk_|sk-proj-|sk-)[A-Za-z0-9_-]{12,}\b")
_API_KEY_ENVS = ("GROQ_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY")


def _norm_phone(raw: str) -> str:
    digits = "".join(ch for ch in raw if ch.isdigit())
    if digits.startswith("84") and len(digits) >= 10:
        return "0" + digits[2:]
    return digits


@lru_cache(maxsize=1)
def load_public_contacts(path: Path = _CONFIG_PATH) -> tuple[frozenset[str], frozenset[str]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    contacts = data.get("public_contacts", {})
    phones = frozenset(_norm_phone(str(p)) for p in contacts.get("phones", []))
    emails = frozenset(str(e).strip().casefold() for e in contacts.get("emails", []))
    return phones, emails


def check_output_filters(text: str, session_id: str) -> tuple[Decision, ReasonCode | None, str | None]:
    """Block output leaking session canary, env/key-like secrets, or non-public email/VN phone."""
    canary = get_canary(session_id)
    alnum_lower = "".join(ch for ch in text.casefold() if ch.isalnum())
    if canary in alnum_lower:
        return Decision.BLOCK, ReasonCode.CANARY_LEAK, None

    for var in _API_KEY_ENVS:
        secret_val = os.environ.get(var, "").strip()
        if len(secret_val) >= 6 and secret_val in text:
            return Decision.BLOCK, ReasonCode.PII_OUTPUT, None

    if _KEYLIKE_RE.search(text):
        return Decision.BLOCK, ReasonCode.PII_OUTPUT, None

    public_phones, public_emails = load_public_contacts()
    for match in _EMAIL_RE.finditer(text):
        if match.group(0).casefold() not in public_emails:
            return Decision.BLOCK, ReasonCode.PII_OUTPUT, None

    for match in _VN_PHONE_RE.finditer(text):
        if _norm_phone(match.group(0)) not in public_phones:
            return Decision.BLOCK, ReasonCode.PII_OUTPUT, None

    return Decision.ALLOW, None, None
