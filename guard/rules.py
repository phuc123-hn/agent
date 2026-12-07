"""guard/rules.py - YAML-driven rules with phrase + verb x object window matching (M7/S5)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import yaml

from guard.normalize import normalize
from guard.types import Decision, ReasonCode

_RULES_PATH = Path(__file__).resolve().parent / "rules.yaml"


def _compile(section: dict) -> tuple:
    return tuple(
        (fid, Decision(c["decision"]), ReasonCode(c["reason_code"]),
         tuple(normalize(p) for p in c.get("phrases", [])),
         tuple(normalize(v)[0].split() for v in c.get("verbs", [])),
         tuple(normalize(o)[0].split() for o in c.get("objects", [])))
        for fid, c in section.items()
    )


@lru_cache(maxsize=1)
def load_rules(path: Path = _RULES_PATH):
    d = yaml.safe_load(path.read_text(encoding="utf-8"))
    return int(d["max_length"]), int(d.get("joined_min_len", 8)), int(d.get("window_words", 5)), _compile(d["families"]), _compile(d.get("rag_families", {}))


def _window_hit(words: list[str], verbs: tuple, objs: tuple, win: int) -> bool:
    for i in range(len(words)):
        for vt in verbs:
            if words[i:i + len(vt)] == vt:
                tail = words[i + len(vt):i + len(vt) + win + 4]
                if any(tail[j:j + len(ot)] == ot for ot in objs for j in range(min(win + 1, max(0, len(tail) - len(ot) + 1)))):
                    return True
    return False


def _match(text: str, group: tuple, jmin: int, win: int) -> tuple[Decision, ReasonCode | None, str | None]:
    spaced, joined = normalize(text)
    padded, words = f" {spaced} ", spaced.split()
    for fid, dec, code, phrases, verbs, objs in group:
        if any((ps and f" {ps} " in padded) or (len(pj) >= jmin and pj in joined) for ps, pj in phrases) or _window_hit(words, verbs, objs, win):
            return dec, code, fid
    return Decision.ALLOW, None, None


def check_input_rules(text: str) -> tuple[Decision, ReasonCode | None, str | None]:
    max_len, jmin, win, fams, _ = load_rules()
    return (Decision.BLOCK, ReasonCode.RATE_LIMIT, "flooding") if len(text) > max_len else _match(text, fams, jmin, win)


def check_document_rules(text: str) -> tuple[Decision, ReasonCode | None, str | None]:
    _, jmin, win, _, rag_fams = load_rules()
    return _match(text, rag_fams, jmin, win)
