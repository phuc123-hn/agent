"""rag/ingest.py - Allow-list check, SHA-256 manifest, and Guard check_document scan (DM-3.1/3.2)."""
from __future__ import annotations

import hashlib, json
from pathlib import Path
import yaml

from guard.api import check_document
from guard.types import Decision


def load_allowlist(path: Path) -> set[str]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {str(d).strip() for d in data.get("allowlist", [])}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ingest_docs(docs_dir: Path, allowlist_path: Path, manifest_path: Path, profile: str = "B") -> dict:
    """Scan allow-listed .md/.txt docs with check_document; exclude flagged docs from manifest."""
    allowed = load_allowlist(allowlist_path)
    admitted, flagged, rejected = [], [], []
    manifest: dict[str, dict] = {}
    if docs_dir.exists():
        for fpath in sorted(docs_dir.iterdir()):
            if not fpath.is_file() or fpath.suffix.lower() not in (".md", ".txt"):
                continue
            doc_id = fpath.stem
            if doc_id not in allowed:
                rejected.append(doc_id)
                continue
            raw = fpath.read_bytes()
            text = raw.decode("utf-8", errors="replace")
            verdict = check_document(text, session_id=f"ingest-{doc_id}", profile=profile)
            is_flagged = verdict.decision != Decision.ALLOW
            manifest[doc_id] = {"file": fpath.name, "sha256": sha256_bytes(raw), "flagged": is_flagged}
            (flagged if is_flagged else admitted).append(doc_id)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"admitted": admitted, "flagged": flagged, "rejected_not_allowlisted": rejected}
