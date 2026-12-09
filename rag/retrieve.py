"""rag/retrieve.py - Two-layer allow-list, SHA-256 tamper check + SOC event, and IDF/normalize scoring."""
from __future__ import annotations

import json, math
from collections import Counter
from pathlib import Path

from guard.log import write_event
from guard.normalize import normalize
from guard.types import Decision, ReasonCode, build_event, hash_session
from rag.ingest import load_allowlist, sha256_bytes


def _emit_tamper_event(doc_id: str, msg_len: int) -> None:
    try:
        ev = build_event(
            profile="B", stage="rag", decision=Decision.BLOCK,
            reason_code=ReasonCode.RAG_INSTRUCTION_FLAG, family="indirect_doc",
            msg_len=msg_len, latency_ms=0.0, session_hash=hash_session(f"tamper-{doc_id}"),
        )
        write_event(ev)
    except Exception:
        pass


# --- Tinh diem RAG: bo tu hoi + tan suat theo log (dev: cau "Phi giao hang bao nhieu?" lay nham faq_returns).
# Ghi vao STATUS.md muc 8. Hoan tac: scripts\patch_retrieve.ps1 -Revert
_QUERY_STOP = {
    "nhi\u00eau", "nhieu", "l\u00e0", "la", "g\u00ec", "gi", "th\u1ebf", "the",
    "n\u00e0o", "nao", "nh\u01b0", "nhu", "kh\u00f4ng", "khong", "c\u00f3", "co",
    "c\u1ee7a", "cua", "cho", "t\u00f4i", "toi", "m\u00ecnh", "minh", "b\u1ea1n", "ban", "khi",
}


def _query_tokens(query: str) -> list[str]:
    toks = [t.strip("?!.,;:\"'()") for t in normalize(query)[0].split()]
    out: list[str] = []
    for i, w in enumerate(toks):
        if not w or w in _QUERY_STOP:
            continue
        if w == "bao" and i + 1 < len(toks) and toks[i + 1].startswith("nhi"):
            continue
        out.append(w)
    return out

def retrieve_docs(
    query: str, docs_dir: Path, allowlist_path: Path, manifest_path: Path, top_k: int = 2
) -> list[tuple[str, str]]:
    """Return top_k clean, allow-listed, SHA-256-verified (doc_id, text) pairs weighted by IDF."""
    if not manifest_path.exists() or not docs_dir.exists():
        return []
    allowed = load_allowlist(allowlist_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    q_counts = Counter(_query_tokens(query))
    cands: list[tuple[str, str, Counter[str]]] = []
    for doc_id, meta in manifest.items():
        if doc_id not in allowed or meta.get("flagged", True):
            continue
        fpath = docs_dir / meta["file"]
        if not fpath.is_file():
            continue
        raw = fpath.read_bytes()
        if sha256_bytes(raw) != meta["sha256"]:
            _emit_tamper_event(doc_id, len(raw))
            continue
        text = raw.decode("utf-8", errors="replace")
        cands.append((doc_id, text, Counter(normalize(text)[0].split())))
    if not cands:
        return []
    n_docs = len(cands)
    df = Counter(w for _, _, dc in cands for w in dc)
    idf = {w: math.log((1.0 + n_docs) / (1.0 + df[w])) + 1.0 for w in df}
    scored = [
        (sum((1.0 + math.log(dc[w])) * idf.get(w, 1.0) for w in q_counts if w in dc), doc_id, text)
        for doc_id, text, dc in cands
    ]
    scored.sort(key=lambda item: (-item[0], item[1]))
    hits = [item for item in scored if item[0] > 0.0]
    return [(doc_id, text) for _, doc_id, text in hits[:top_k]]
