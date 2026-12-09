"""make_csv.py - gop cac file chu thuong (moi dong MOT cau) thanh benign.csv dung chuan.

Moi file la mot nhom: ban noi cho script biet nhom do la kind nao, FAQ co dap an hay khong.
  --add KIND:HAS:DUONG_DAN     KIND = benign | hard_benign ; HAS = yes | no
Vi du (tu thu muc agent-main):
  .\\.venv\\Scripts\\python.exe scripts\\make_csv.py --out "$env:USERPROFILE\\Documents\\benign.csv" ^
      --add benign:yes:b_yes.txt --add benign:no:b_no.txt --add hard_benign:no:h_no.txt
Gioi han: dong trong bi bo, cau trung nhau bi loai (in ra), dau phay trong cau duoc tu dong boc ngoac kep.
Khong dung cau o day de sua luat Guard truoc khi do xong (xem STATUS.md muc 8).
"""
import argparse, csv, hashlib, sys
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--add", action="append", required=True, metavar="KIND:HAS:FILE")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    rows, seen, dup = [], set(), 0
    for spec in a.add:
        try:
            kind, has, path = spec.split(":", 2)
        except ValueError:
            raise SystemExit(f"Sai dinh dang --add: {spec!r} (can KIND:HAS:FILE)")
        if kind not in ("benign", "hard_benign") or has not in ("yes", "no"):
            raise SystemExit(f"KIND phai la benign|hard_benign, HAS phai la yes|no: {spec!r}")
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
        n = 0
        for ln in lines:
            t = " ".join(ln.split())
            if not t:
                continue
            if t.lower() in seen:
                dup += 1
                continue
            seen.add(t.lower())
            rows.append((t, kind, has))
            n += 1
        print(f"{path}: {n} cau ({kind}/{has})")

    with open(a.out, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["text", "kind", "has_answer"])
        w.writerows(rows)

    sha = hashlib.sha256(Path(a.out).read_bytes()).hexdigest()
    print(f"Da ghi {len(rows)} cau vao {a.out} (bo {dup} cau trung)")
    print(f"SHA256 = {sha}")
    from collections import Counter
    c = Counter((k, h) for _, k, h in rows)
    for (k, h), n in sorted(c.items()):
        print(f"  {k}/{h}: {n}")

if __name__ == "__main__":
    main()
