"""Bandit ve Semgrep ham JSON çıktılarını ortak bulgu şemasına dönüştürür.

Girdi : results/raw/bandit.json, results/raw/semgrep.json
Çıktı : results/processed/findings.csv

Ortak şema (her satır bir uyarı):
    sample_id  : örnek kimliği (dosya adı, .py olmadan)
    tool       : Bandit | Semgrep
    file       : ham çıktıdaki dosya yolu
    line       : uyarının satırı
    rule_id    : aracın kural kimliği (ör. B602)
    cwe        : aracın kendi verdiği CWE (CWE-078 biçiminde, 3 haneli)
    severity   : aracın verdiği önem düzeyi
    confidence : yalnız Bandit (Semgrep için boş)

Kullanım: python scripts/normalize.py
"""
import csv
import json
import re
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results" / "processed" / "findings.csv"
FIELDS = ["sample_id", "tool", "file", "line", "rule_id", "cwe", "severity", "confidence"]


def sample_id(path):
    # PureWindowsPath hem "\" hem "/" ayırıcısını tanır; çıktılar Windows'ta üretildi.
    return PureWindowsPath(path).stem


def format_cwe(value):
    """Bandit'in sayısal kimliğini (78) ve Semgrep'in metnini ('CWE-78: ...') CWE-078 yapar."""
    if value is None or value == "":
        return ""
    if isinstance(value, dict):
        value = value.get("id", "")
    if isinstance(value, list):
        value = value[0] if value else ""
    match = re.search(r"(?:CWE-)?(\d+)", str(value), re.IGNORECASE)
    return f"CWE-{int(match.group(1)):03d}" if match else ""


def bandit_rows():
    data = json.loads((RAW / "bandit.json").read_text(encoding="utf-8"))
    for x in data.get("results", []):
        yield {
            "sample_id": sample_id(x["filename"]),
            "tool": "Bandit",
            "file": x["filename"],
            "line": x["line_number"],
            "rule_id": x["test_id"],
            "cwe": format_cwe(x.get("issue_cwe")),
            "severity": x.get("issue_severity", ""),
            "confidence": x.get("issue_confidence", ""),
        }


def semgrep_rows():
    data = json.loads((RAW / "semgrep.json").read_text(encoding="utf-8"))
    for x in data.get("results", []):
        extra = x.get("extra") or {}
        meta = extra.get("metadata") or {}
        yield {
            "sample_id": sample_id(x["path"]),
            "tool": "Semgrep",
            "file": x["path"],
            "line": (x.get("start") or {}).get("line", ""),
            "rule_id": x["check_id"],
            "cwe": format_cwe(meta.get("cwe")),
            "severity": extra.get("severity", ""),
            "confidence": "",
        }


def main():
    rows = list(bandit_rows()) + list(semgrep_rows())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    n_bandit = sum(r["tool"] == "Bandit" for r in rows)
    print(f"Bandit: {n_bandit} uyarı, Semgrep: {len(rows) - n_bandit} uyarı")
    print(f"Yazıldı: {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
