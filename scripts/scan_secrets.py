"""scripts/scan_secrets.py - Scan repo, UTF-16/binary bytes, logs, and git history for env secrets."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

_ENV_VARS = ("GROQ_API_KEY", "GUARD_HMAC_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "FLASK_SECRET_KEY")
_SKIP_DIRS = frozenset({".venv", "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules"})
_SKIP_FILES = frozenset({".env"})


def get_configured_secrets() -> list[str]:
    return [os.environ.get(v, "").strip() for v in _ENV_VARS if len(os.environ.get(v, "").strip()) >= 4]


def _needles(secrets: list[str]) -> tuple[bytes, ...]:
    out: list[bytes] = []
    for s in secrets:
        out.append(s.encode("utf-8"))
        out.append(s.encode("utf-16-le"))
    return tuple(out)


def _scan_git_history(base: Path, needles: tuple[bytes, ...]) -> int:
    if not (base / ".git").exists():
        return 0
    try:
        proc = subprocess.Popen(
            ["git", "-C", str(base), "log", "--all", "-p", "--text", "--no-color"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return 0
    hits = 0
    assert proc.stdout is not None
    overlap = max(len(n) for n in needles)
    tail = b""
    while True:
        chunk = proc.stdout.read(65536)
        if not chunk:
            break
        buf = tail + chunk
        for n in needles:
            hits += buf.count(n)
        tail = buf[-(overlap - 1):] if overlap > 1 and len(buf) >= overlap else (buf if overlap > 1 else b"")
    proc.wait()
    return hits


def scan_repo(root: Path | None = None, extra_logs_dir: Path | None = None) -> int | None:
    """Return raw UTF-8/UTF-16-LE match count across files, logs, and git history; None if no key set."""
    secrets = get_configured_secrets()
    if not secrets:
        return None

    needles = _needles(secrets)
    base = root or Path(__file__).resolve().parent.parent
    scan_roots = [base]
    if extra_logs_dir is not None and extra_logs_dir.exists():
        scan_roots.append(extra_logs_dir)

    count = 0
    seen: set[Path] = set()
    for scan_root in scan_roots:
        for dirpath, dirnames, filenames in os.walk(scan_root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in filenames:
                if name in _SKIP_FILES:
                    continue
                fpath = Path(dirpath) / name
                resolved = fpath.resolve()
                if resolved in seen:
                    continue
                seen.add(resolved)
                try:
                    data = fpath.read_bytes()
                except OSError:
                    continue
                for n in needles:
                    count += data.count(n)

    count += _scan_git_history(base, needles)
    return count


def main() -> int:
    ev_path = os.environ.get("CHATBOT_EVENTS_PATH", "").strip()
    extra = Path(ev_path).resolve().parent if ev_path else None
    total = scan_repo(extra_logs_dir=extra)
    if total is None:
        print("SKIPPED")
        return 2
    print(total)
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
