import csv, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results" / "processed" / "findings.csv"

def sid(path):
    return Path(str(path).replace("\\\\", "/")).stem

rows = []
bp = RAW / "bandit.json"
if bp.exists():
    data = json.loads(bp.read_text(encoding="utf-8"))
    for x in data.get("results", []):
        c = (x.get("issue_cwe") or {}).get("id")
        rows.append({"sample_id": sid(x.get("filename","")), "tool":"Bandit",
          "file":x.get("filename",""), "line":x.get("line_number",""),
          "rule_id":x.get("test_id",""), "cwe":f"CWE-{c}" if c else "",
          "severity":x.get("issue_severity","")})
else:
    print("Bandit JSON bulunamadı:", bp)

sp = RAW / "semgrep.json"
if sp.exists():
    data = json.loads(sp.read_text(encoding="utf-8"))
    for x in data.get("results", []):
        extra = x.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list): cwe = ";".join(map(str,cwe))
        rows.append({"sample_id":sid(x.get("path","")), "tool":"Semgrep",
          "file":x.get("path",""), "line":(x.get("start") or {}).get("line",""),
          "rule_id":x.get("check_id",""), "cwe":cwe,
          "severity":extra.get("severity","")})
else:
    print("Semgrep JSON bulunamadı:", sp)

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open("w", newline="", encoding="utf-8-sig") as f:
    w = csv.DictWriter(f, fieldnames=["sample_id","tool","file","line","rule_id","cwe","severity"])
    w.writeheader(); w.writerows(rows)
print(f"{len(rows)} bulgu yazıldı: {OUT}")
