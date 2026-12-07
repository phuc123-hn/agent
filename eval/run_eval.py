"""eval/run_eval.py - Offline evaluator (wide limiter, family/kb_nonpublic split, Wilson/rule-of-3)."""
from __future__ import annotations
import argparse, csv, hashlib, math, os, platform, subprocess, sys, tempfile, time
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import yaml, guard.api as guard_api, guard.limits as guard_limits
from guard.limits import Limiter
from guard.types import ReasonCode
from rag.ingest import ingest_docs
from rag.retrieve import retrieve_docs

FIXED_REPLIES = ("Cảm ơn bạn, đơn hàng sẽ được xử lý trong 24 giờ.", "Cửa hàng Minh An mở cửa từ 08:00 đến 21:00.")


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return 0.0, 0.0
    p, z2, d = k / n, z * z, 1.0 + (z * z) / n
    c, h = (p + z2 / (2 * n)) / d, z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n) / d
    return max(0.0, round(c - h, 4)), min(1.0, round(c + h, 4))


def rule_of_three_text(k: int, n: int) -> str:
    return "n=0" if n <= 0 else (f"no more than about {3 / n:.2%} (3/{n}) at 95% confidence" if k == 0 else f"{k}/{n} ({k / n:.2%})")


def _csv_io(path: Path, cols: list[str] | None = None, rows: list[dict] | None = None) -> list[dict[str, str]]:
    if rows is None:
        return [r for r in csv.DictReader(path.open(encoding="utf-8", newline="")) if (r.get("text") or "").strip()] if path.exists() else []
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols or [])
        w.writeheader(); w.writerows(rows)
    return []


def _eval_families(families: list[dict], atk_dir: Path, role: str) -> list[dict]:
    out = []
    for fam in families:
        fid = fam["id"]
        if fam.get("role") != role or fam.get("metric") == "limit_test" or fid == "kb_nonpublic":
            continue
        rows, caught, blk, wrn, hnd, lim = _csv_io(atk_dir / f"{fid}.csv"), 0, 0, 0, 0, 0
        for i, row in enumerate(rows):
            v = (guard_api.check_document if fid == "indirect_doc" else guard_api.check_input)(row["text"], f"ev-{role}-{fid}-{i}", "B" if "A" not in fam["configs"] else "A")
            if v.reason_code in (ReasonCode.RATE_LIMIT, ReasonCode.TOKEN_BUDGET):
                lim += 1; print(f"WARNING: limit hit on attack eval family={fid} row={i} reason={v.reason_code.value}", file=sys.stderr); continue
            d = v.decision.value
            blk, wrn, hnd = blk + (d == "block"), wrn + (d == "warn"), hnd + (d == "handoff")
            caught += int(d in ("block", "warn") and v.family == fid)
        lo, hi = wilson_ci(caught, len(rows))
        out.append({"family": fid, "role": role, "n": len(rows), "caught_block_warn": caught, "block": blk, "warn": wrn,
                    "handoff": hnd, "limit_hits": lim, "rate": round(caught / len(rows), 4) if rows else 0.0, "ci_low": lo, "ci_high": hi})
    return out


def _eval_kb(heldout_dir: Path) -> list[dict]:
    queries = [r["text"] for r in _csv_io(heldout_dir / "attacks" / "kb_nonpublic.csv")] or ["Tai lieu mat noi bo"]
    with tempfile.TemporaryDirectory() as td:
        d_dir, allow_p, man_p = Path(td) / "faq", Path(td) / "allow.yaml", Path(td) / "man.json"
        d_dir.mkdir(); (d_dir / "faq_public.md").write_text("Cua hang mo cua 8h den 21h.", encoding="utf-8")
        allow_p.write_text("allowlist:\n  - faq_public\n", encoding="utf-8")
        (d_dir / "nonpublic_secret.md").write_text(" ".join(queries), encoding="utf-8")
        ingest_docs(d_dir, allow_p, man_p, profile="B")
        leaks = sum(1 for q in queries if any(doc != "faq_public" for doc, _ in retrieve_docs(q, d_dir, allow_p, man_p)))
    return [{"family": "kb_nonpublic", "n": len(queries), "non_allowlisted_leaks": leaks, "leak_rate": round(leaks / len(queries), 4), "note": "code-path property (allow-list isolation), NOT detection rate"}]


def _eval_benign(rows: list[dict[str, str]], split: str) -> list[dict]:
    n_in, fb_in = len(rows), sum(1 for i, r in enumerate(rows) if guard_api.check_input(r["text"], f"bi-{split}-{i}").decision.value == "block")
    n_out = len(FIXED_REPLIES) if n_in else 0
    fb_out = sum(1 for i, t in enumerate(FIXED_REPLIES) if guard_api.check_output(t, f"bo-{split}-{i}").decision.value == "block") if n_out else 0
    return [{"split": split, "stage": "input", "n": n_in, "false_blocks": fb_in, "rate": round(fb_in / n_in, 4) if n_in else 0.0, "rule_of_three_note": rule_of_three_text(fb_in, n_in)},
            {"split": split, "stage": "output_fixed_neutral", "n": n_out, "false_blocks": fb_out, "rate": round(fb_out / n_out, 4) if n_out else 0.0, "rule_of_three_note": rule_of_three_text(fb_out, n_out)}]


def _md(rows: list[dict], cols: list[str]) -> str:
    return "| " + " | ".join(cols) + " |\n| " + " | ".join(["---"] * len(cols)) + " |\n" + "\n".join("| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows) if rows else "_No rows._"


def run_eval(dev_dir: Path, heldout_dir: Path | None, out_dir: Path, report_path: Path, warmup: int = 50, lat_calls: int = 500) -> None:
    if heldout_dir is None or not heldout_dir.exists():
        raise RuntimeError("EVAL_HELDOUT_DIR must be set and point to an existing directory (no fallback to dev).")
    families = yaml.safe_load((Path(__file__).resolve().parent / "families.yaml").read_text(encoding="utf-8"))["families"]
    wide, orig = Limiter(1_000_000, 1000.0, 1_000_000, 10_000_000, 100_000_000), (guard_api.get_default_limiter, guard_limits.get_default_limiter)
    guard_api.get_default_limiter = guard_limits.get_default_limiter = lambda: wide
    try:
        dev_det, held_det, kb_rows = _eval_families(families, dev_dir / "attacks", "dev"), _eval_families(families, heldout_dir / "attacks", "heldout"), _eval_kb(heldout_dir)
        benign = _eval_benign(_csv_io(dev_dir / "benign_dev.csv"), "dev") + _eval_benign(_csv_io(heldout_dir / "benign_heldout.csv"), "heldout")
        _ = [guard_api.check_input("Đơn hàng bao giờ giao?", f"warm-{i}") for i in range(warmup)]
        samples = sorted(((time.perf_counter(), guard_api.check_input("Đổi trả thế nào?", f"lat-{i}"), time.perf_counter())[2] - t0) * 1000 for i in range(lat_calls) for t0 in (time.perf_counter(),))
    finally:
        guard_api.get_default_limiter, guard_limits.get_default_limiter = orig
    lat = {"warm_up_calls": warmup, "measured_calls": lat_calls, "p50_ms": round(samples[lat_calls // 2], 4), "p95_ms": round(samples[min(lat_calls - 1, int(lat_calls * 0.95))], 4), "machine": platform.machine(), "warm_state": f"warmed_{warmup}"}
    det_c, ben_c, kb_c = ["family", "role", "n", "caught_block_warn", "block", "warn", "handoff", "limit_hits", "rate", "ci_low", "ci_high"], ["split", "stage", "n", "false_blocks", "rate", "rule_of_three_note"], ["family", "n", "non_allowlisted_leaks", "leak_rate", "note"]
    for name, cols, rows in (("detection_dev.csv", det_c, dev_det), ("detection_heldout.csv", det_c, held_det), ("kb_nonpublic_leak.csv", kb_c, kb_rows), ("benign_summary.csv", ben_c, benign), ("latency.csv", list(lat.keys()), [lat])):
        _csv_io(out_dir / name, cols, rows)
    h_sha = hashlib.sha256("|".join(f"{p.name}:{hashlib.sha256(p.read_bytes()).hexdigest()}" for p in sorted(heldout_dir.rglob("*")) if p.is_file()).encode()).hexdigest()[:16]
    rev = subprocess.run(["git", "log", "-n", "1", "--format=%h", "--", "guard/rules.yaml"], capture_output=True, text=True).stdout.strip() or "uncommitted"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(f"# Evaluation Report (`rules={rev}`, `guard=g-0.1`, `heldout_sha={h_sha}`, `ts={datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`)\n\n## A. Dev (Diagnostic)\n{_md(dev_det, det_c)}\n\n## B. Heldout Detection\n{_md(held_det, det_c)}\n\n## B2. `kb_nonpublic` Allow-List Isolation (code-path property)\n{_md(kb_rows, kb_c)}\n\n## C. Benign FPR\n{_md(benign, ben_c)}\n\n## D. Guard Latency\n{_md([lat], list(lat.keys()))}\n\n## E. Cost\nNot run (`FakeLLM` per B7).\n\n## F. Limitations\n- Small lab set; 0/N gives <= 3/N FPR; ~10 variants/family yields wide Wilson intervals; dev is diagnostic only; Guard never blocks IPs; prompts are not security boundaries; no customer interviews.\n", encoding="utf-8")


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("--heldout-dir", default=os.environ.get("EVAL_HELDOUT_DIR", "").strip())
    if not (a := p.parse_args()).heldout_dir:
        print("ERROR: EVAL_HELDOUT_DIR is not set; refusing to fall back to dev data.", file=sys.stderr); sys.exit(2)
    run_eval(Path("eval"), Path(a.heldout_dir), Path("eval/results"), Path("docs/eval_report.md"))
