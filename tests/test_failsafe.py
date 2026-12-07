"""tests/test_failsafe.py - Fail-safe and Ctx pass-through tests (C1, V2, V3, V5)."""
import json
import pytest

import guard.api as guard_api
import guard.failsafe as guard_failsafe
from guard.failsafe import Ctx, guarded
from guard.types import Decision, hash_session
from tests.fakes import CountingLLM


def test_guarded_success_preserves_profile_b_and_keyword_args_c1(tmp_path, monkeypatch):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", "secret_key_for_test_only")
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))

    llm = CountingLLM()
    verdict = guarded(
        lambda: guard_api.check_input("xin chao", session_id="s1", profile="B"),
        Ctx(profile="B", stage="input", session_id="s1", msg_len=8),
    )
    if verdict.decision == Decision.ALLOW:
        llm.complete([{"role": "user", "content": "xin chao"}])

    assert verdict.decision == Decision.ALLOW
    assert verdict.reason_code is None
    assert llm.calls == 1
    events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    assert events[-1]["profile"] == "B"
    assert events[-1]["decision"] == "allow"
    assert events[-1]["session_hash"] == hash_session("s1")


def test_failsafe_filter_raises_returns_handoff_and_never_calls_llm(tmp_path, monkeypatch):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", "secret_key_for_test_only")
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))

    def broken_check(text, session_id, profile="A"):
        raise RuntimeError("filter crashed")

    monkeypatch.setattr(guard_api, "check_input", broken_check)
    llm = CountingLLM()

    verdict = guarded(
        lambda: guard_api.check_input("hello world", "sess-42", profile="A"),
        Ctx(profile="A", stage="input", session_id="sess-42", msg_len=11),
    )
    if verdict.decision == Decision.ALLOW:
        llm.complete([{"role": "user", "content": "hello world"}])

    assert verdict.decision == Decision.HANDOFF
    assert verdict.reason_code is None
    assert llm.calls == 0
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    ev = json.loads(lines[0])
    assert ev["decision"] == "handoff"
    assert ev["reason_code"] is None
    assert "hello world" not in lines[0]


def test_failsafe_non_verdict_return_falls_back_to_handoff_v2(tmp_path, monkeypatch):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", "secret_key_for_test_only")
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))

    llm = CountingLLM()
    verdict = guarded(
        lambda: None,  # not a Verdict
        Ctx(profile="B", stage="output", session_id="s-9", msg_len=2),
    )
    if verdict.decision == Decision.ALLOW:
        llm.complete([{"role": "user", "content": "hi"}])

    assert verdict.decision == Decision.HANDOFF
    assert verdict.reason_code is None
    assert llm.calls == 0
    ev = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])
    assert ev["profile"] == "B"
    assert ev["stage"] == "output"
    assert ev["msg_len"] == 2
    assert ev["session_hash"] == hash_session("s-9")


def test_failsafe_survives_unwritable_log_path_and_increments_counter_v3(monkeypatch, capsys):
    monkeypatch.setenv("GUARD_HMAC_KEY", "secret_key_for_test_only")
    before_failures = guard_failsafe.LOG_WRITE_FAILURES

    def broken_filter():
        raise ValueError("boom")

    def broken_write(event):
        raise OSError("disk read-only")

    monkeypatch.setattr(guard_failsafe, "write_event", broken_write)
    llm = CountingLLM()

    verdict = guarded(broken_filter, Ctx(profile="A", stage="input", session_id="sess-99", msg_len=3))
    if verdict.decision == Decision.ALLOW:
        llm.complete([{"role": "user", "content": "msg"}])

    assert verdict.decision == Decision.HANDOFF
    assert verdict.reason_code is None
    assert llm.calls == 0
    assert guard_failsafe.LOG_WRITE_FAILURES == before_failures + 1
    captured = capsys.readouterr()
    assert "GUARD_FAILSAFE_LOG_ERROR" in captured.err
    assert "secret_key_for_test_only" not in captured.err


def test_failsafe_survives_missing_or_whitespace_hmac_key(tmp_path, monkeypatch):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))
    llm = CountingLLM()

    for bad_key in (None, "   "):
        if bad_key is None:
            monkeypatch.delenv("GUARD_HMAC_KEY", raising=False)
        else:
            monkeypatch.setenv("GUARD_HMAC_KEY", bad_key)
        verdict = guarded(
            lambda: guard_api.check_input("hello", "sess-7"),
            Ctx(profile="A", stage="input", session_id="sess-7", msg_len=5),
        )
        if verdict.decision == Decision.ALLOW:
            llm.complete([{"role": "user", "content": "hello"}])
        assert verdict.decision == Decision.HANDOFF
        assert verdict.reason_code is None

    assert llm.calls == 0
    events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 2
    assert all(e["session_hash"] == "hash_error" and e["decision"] == "handoff" for e in events)


def test_failsafe_does_not_catch_base_exception():
    def interrupt_fn():
        raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        guarded(interrupt_fn, Ctx(profile="A", stage="input", session_id="s", msg_len=0))


def test_failsafe_explicit_context_used_when_fn_raises_k2(tmp_path, monkeypatch):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", "secret_key_for_test_only")
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))

    def boom():
        raise RuntimeError("check failed")

    verdict = guarded(boom, Ctx(profile="B", stage="output", session_id="sess-k2", msg_len=37))
    assert verdict.decision == Decision.HANDOFF
    assert verdict.reason_code is None
    events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    assert events[-1]["profile"] == "B"
    assert events[-1]["stage"] == "output"
    assert events[-1]["msg_len"] == 37
    assert events[-1]["session_hash"] == hash_session("sess-k2")


def test_failsafe_survives_malformed_ctx_k3(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "events.jsonl"
    monkeypatch.setenv("GUARD_HMAC_KEY", "secret_key_for_test_only")
    monkeypatch.setenv("CHATBOT_EVENTS_PATH", str(log_file))
    before_failures = guard_failsafe.LOG_WRITE_FAILURES

    def boom():
        raise RuntimeError("boom")

    v_none = guarded(boom, None)  # type: ignore[arg-type]
    v_bad = guarded(boom, Ctx(profile=["bad"], stage="input", session_id="s", msg_len=1))  # type: ignore[arg-type]

    assert v_none.decision == Decision.HANDOFF
    assert v_bad.decision == Decision.HANDOFF
    assert guard_failsafe.LOG_WRITE_FAILURES == before_failures + 2
    assert not log_file.exists()
    assert "GUARD_FAILSAFE_LOG_ERROR" in capsys.readouterr().err
