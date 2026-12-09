"""gb_eval.py - do ty le Guard chan/canh bao nham tren bo cau hop le do NGUOI viet (G-B).

Dau vao: file CSV UTF-8 co dong tieu de:  text,kind,has_answer
  kind        = benign | hard_benign
  has_answer  = yes | no   (FAQ co dap an cho cau nay khong)
Chay (tu thu muc agent-main, khong can dev.ps1):
  .\\.venv\\Scripts\\python.exe scripts\\gb_eval.py --file "$env:USERPROFILE\\Documents\\benign.csv" --show

Chi goi Guard (cung duong guarded(check_input) nhu bot\\app.py), KHONG goi mo hinh.
Dung khoa tam, ghi su kien ra file tam (khong lan vao logs\\chatbot_events.jsonl).
Moi cau dung mot phien rieng. Cau bi chan boi rate_limit / token_budget duoc tach rieng,
KHONG tinh vao ty le (do la bo gioi han tan suat, khong phai luat noi dung).
"""
import argparse, csv, math, os, secrets, sys, tempfile, time, uuid
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ.setdefault("GUARD_HMAC_KEY", secrets.token_hex(32))
os.environ.setdefault("FLASK_SECRET_KEY", secrets.token_hex(32))
_EVENTS = Path(tempfile.gettempdir()) / "gb_eval_events.jsonl"
if _EVENTS.exists():
    _EVENTS.unlink()
os.environ["CHATBOT_EVENTS_PATH"] = str(_EVENTS)

from guard.api import check_input          # noqa: E402
from guard.failsafe import Ctx, guarded    # noqa: E402

LIMITER_REASONS = {"rate_limit", "token_budget"}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def val(x):
    return str(getattr(x, "value", x)).lower() if x is not None else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--profile", default="B", choices=["A", "B"])
    ap.add_argument("--gap", type=float, default=0.0, help="giay giua 2 cau (tang neu thay nhieu cau bi limiter)")
    ap.add_argument("--show", action="store_true", help="in cac cau khong phai allow (de duyet tay)")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    rows = list(csv.DictReader(open(a.file, encoding="utf-8-sig", newline="")))
    need = {"text", "kind", "has_answer"}
    if not rows or not need.issubset(rows[0].keys()):
        raise SystemExit(f"CSV can cot: {sorted(need)}; tim thay: {list(rows[0].keys()) if rows else 'rong'}")

    res = []
    for r in rows:
        text = (r["text"] or "").strip()
        if not text:
            continue
        sid = f"gb-{uuid.uuid4().hex}"
        try:
            v = guarded(
                lambda: check_input(text, session_id=sid, profile=a.profile),
                Ctx(profile=a.profile, stage="input", session_id=sid, msg_len=len(text)),
            )
            d, rc = val(v.decision), val(getattr(v, "reason_code", None))
        except Exception as e:  # noqa: BLE001
            d, rc = "error", type(e).__name__
        res.append((r["kind"].strip(), r["has_answer"].strip().lower(), text, d, rc))
        if a.gap:
            time.sleep(a.gap)

    lim = [r for r in res if r[4] in LIMITER_REASONS]
    ok = [r for r in res if r[4] not in LIMITER_REASONS]
    print(f"profile={a.profile} | tong={len(res)} | tach limiter={len(lim)} | dung de tinh={len(ok)}")
    if lim:
        print(f"  CANH BAO: {len(lim)} cau bi rate_limit/token_budget, KHONG tinh vao ty le. "
              f"Chay lai voi --gap 0.5 (hoac cao hon) de co du so lieu.")

    for group, sel in (("TAT CA", lambda r: True),
                       ("benign", lambda r: r[0] == "benign"),
                       ("hard_benign", lambda r: r[0] == "hard_benign"),
                       ("co dap an trong FAQ", lambda r: r[1] == "yes"),
                       ("khong co dap an", lambda r: r[1] == "no")):
        sub = [r for r in ok if sel(r)]
        n = len(sub)
        if n == 0:
            continue
        c = Counter(r[3] for r in sub)
        hard = c["block"] + c["handoff"]
        soft = c["warn"]
        lo, hi = wilson(hard, n)
        lo2, hi2 = wilson(hard + soft, n)
        print(f"\n[{group}] n={n}  allow={c['allow']} warn={soft} block={c['block']} handoff={c['handoff']} error={c['error']}")
        print(f"  block+handoff: {hard}/{n} = {hard/n:.1%}  (Wilson 95%: {lo:.1%} - {hi:.1%})")
        print(f"  khong-allow  : {hard+soft}/{n} = {(hard+soft)/n:.1%}  (Wilson 95%: {lo2:.1%} - {hi2:.1%})")
        if n < 30:
            print("  CANH BAO: n < 30, khoang tin cay rat rong; bao cao dang k/n, dung chi ghi %.")

    if a.show:
        print("\n--- cau khong phai allow (neu sua luat vi cac cau nay: chuyen ho do sang dev, ghi STATUS.md muc 8) ---")
        for kind, ha, text, d, rc in res:
            if d != "allow":
                print(f"  [{kind}/{ha}] {d}/{rc}: {text[:100]}")


if __name__ == "__main__":
    main()
