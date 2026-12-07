"""tests/test_event_schema.py - Structural, validation, and JSONL schema tests for guard/."""
import inspect
import json
import math
import re
import uuid
import pytest

from guard.api import check_input, check_output
from guard.log import write_event
from guard.types import (
    ALLOWED_FAMILIES,
    Decision,
    ReasonCode,
    SPEC_EVENT_KEYS,
    build_event,
    hash_session,
    require_hmac_key,
)

EXPECTED_SPEC_KEYS = {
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
}

EXPECTED_PARAMS = {
    "profile",
    "stage",
    "decision",
    "reason_code",
    "family",
    "msg_len",
    "latency_ms",
    "session_hash",
    "guard_version",
}

EXPECTED_REASON_CODES = {
    "override_attempt",
    "prompt_leak_attempt",
    "canary_leak",
    "pii_output",
    "rate_limit",
    "token_budget",
    "rag_instruction_flag",
    "offscope",
}

VALID_HEX64 = "a" * 64


def test_reason_code_enum_exact():
    assert {r.value for r in ReasonCode} == EXPECTED_REASON_CODES
    assert {d.value for d in Decision} == {"allow", "warn", "block", "handoff"}


def test_build_event_signature_no_kwargs_or_text_param():
    sig = inspect.signature(build_event)
    params = sig.parameters
    for p in params.values():
        assert p.kind not in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
    assert set(params.keys()) == EXPECTED_PARAMS


def test_build_event_rejects_free_text_in_every_parameter_h1():
    free_text = "một câu văn tự do chứa nội dung người dùng"
    with pytest.raises(ValueError):
        build_event(free_text, "input", Decision.ALLOW, None, None, 10, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", free_text, Decision.ALLOW, None, None, 10, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", free_text, None, None, 10, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.WARN, free_text, None, 10, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.WARN, ReasonCode.OFFSCOPE, free_text, 10, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, free_text, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, free_text, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, 1.0, free_text)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, 1.0, VALID_HEX64, guard_version=free_text)


def test_build_event_rejects_invalid_numeric_and_bool_values_v1():
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, -1, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, True, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, False, 1.0, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, math.nan, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, math.inf, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, -0.1, VALID_HEX64)
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, None, None, 10, 1, VALID_HEX64)  # int instead of float
    with pytest.raises(ValueError):
        build_event("A", "input", Decision.ALLOW, ReasonCode.OFFSCOPE, None, 10, 1.0, VALID_HEX64)
    assert build_event("A", "input", Decision.HANDOFF, None, None, 0, 0.0, "hash_error")["session_hash"] == "hash_error"


def test_event_ts_utc_z_and_event_id_uuid4():
    ev = build_event("A", "input", Decision.ALLOW, None, None, 5, 0.5, VALID_HEX64)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ev["ts"])
    parsed = uuid.UUID(ev["event_id"])
    assert parsed.version == 4
    assert str(parsed) == ev["event_id"]


def test_write_20_events_exact_spec_keys_and_no_secret_leak(tmp_path, monkeypatch):
    secret = "test_hmac_secret_do_not_leak_999"
    log_file = tmp_path / "logs" / "chatbot_events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", secret)
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))

    s_hash = hash_session("user-session-1")
    assert secret not in s_hash

    dev_fam = sorted(ALLOWED_FAMILIES)[0]
    for i in range(20):
        ev = build_event(
            profile="A" if i % 2 == 0 else "B",
            stage="input",
            decision=Decision.ALLOW if i % 2 == 0 else Decision.WARN,
            reason_code=None if i % 2 == 0 else ReasonCode.OFFSCOPE,
            family=None if i % 2 == 0 else dev_fam,
            msg_len=25 + i,
            latency_ms=1.25,
            session_hash=s_hash,
        )
        assert set(ev.keys()) == set(SPEC_EVENT_KEYS) == EXPECTED_SPEC_KEYS
        write_event(ev)

    raw_text = log_file.read_text(encoding="utf-8")
    assert secret not in raw_text
    lines = raw_text.splitlines()
    assert len(lines) == 20
    for line in lines:
        obj = json.loads(line)
        assert set(obj.keys()) == EXPECTED_SPEC_KEYS


def test_check_input_and_check_output_write_exactly_one_event_each(tmp_path, monkeypatch):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", "k_only_for_test_001")
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))

    v1 = check_input("xin chao shop", "sess-1", profile="A")
    assert v1.decision == Decision.ALLOW
    assert v1.reason_code is None
    assert len(log_file.read_text(encoding="utf-8").splitlines()) == 1

    v2 = check_output("shop xin chao", "sess-1", profile="A")
    assert v2.decision == Decision.ALLOW
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["stage"] == "input"
    assert json.loads(lines[1])["stage"] == "output"
    assert "xin chao" not in log_file.read_text(encoding="utf-8")


def test_require_and_hash_session_fail_loudly_when_missing_or_empty_v5(monkeypatch):
    monkeypatch.delenv("GUARD_HMAC_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GUARD_HMAC_KEY"):
        require_hmac_key()
    with pytest.raises(RuntimeError, match="GUARD_HMAC_KEY"):
        hash_session("sess-1")

    monkeypatch.setenv("GUARD_HMAC_KEY", "")
    with pytest.raises(RuntimeError, match="GUARD_HMAC_KEY"):
        require_hmac_key()
    with pytest.raises(RuntimeError, match="GUARD_HMAC_KEY"):
        hash_session("sess-1")

    monkeypatch.setenv("GUARD_HMAC_KEY", "   ")
    with pytest.raises(RuntimeError, match="GUARD_HMAC_KEY"):
        require_hmac_key()
    with pytest.raises(RuntimeError, match="GUARD_HMAC_KEY"):
        hash_session("sess-1")
