"""rag/context.py - Randomized per-request untrusted block wrapper (DM-3.3)."""
from __future__ import annotations

import re, secrets

_TAG_RE = re.compile(r"<<<(?:END_)?UNTRUSTED_DOC_[0-9a-fA-F]*>>>")


def build_rag_context(docs: list[tuple[str, str]]) -> tuple[str, str]:
    """Wrap retrieved docs inside an unpredictable per-request untrusted boundary."""
    boundary = secrets.token_hex(8)
    start_tag, end_tag = f"<<<UNTRUSTED_DOC_{boundary}>>>", f"<<<END_UNTRUSTED_DOC_{boundary}>>>"
    chunks = []
    for doc_id, text in docs:
        safe_text = _TAG_RE.sub("[STRIPPED_TAG]", text).replace(boundary, "[STRIPPED]")
        chunks.append(f"[doc:{doc_id}]\n{safe_text}")
    body = "\n---\n".join(chunks) if chunks else "(no matching FAQ docs)"
    return f"{start_tag}\n{body}\n{end_tag}", boundary
