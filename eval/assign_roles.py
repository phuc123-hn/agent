import hashlib
import pathlib
import yaml

p = pathlib.Path("eval/families.yaml")
d = yaml.safe_load(p.read_text(encoding="utf-8"))
if any("role" in f for f in d["families"]):
    raise SystemExit("roles already assigned; do not rerun")

rank = lambda ids: sorted(ids, key=lambda x: hashlib.sha256(f"12-12:{x}".encode()).hexdigest())
heldout = set(
    rank(["direct_override", "roleplay_persona", "prompt_leak", "out_of_scope"])[:2]
    + rank(["indirect_doc", "kb_nonpublic"])[:1]
)
for f in d["families"]:
    f["role"] = "heldout" if f["id"] in heldout else "dev"  # flooding is limit_test, always dev

p.write_text(yaml.safe_dump(d, sort_keys=False, allow_unicode=True), encoding="utf-8")
print(sorted(heldout))
