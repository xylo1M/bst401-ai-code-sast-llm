import json
import csv
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

RAW_DIR = BASE_DIR / "results" / "raw"
OUTPUT_PATH = BASE_DIR / "results" / "normalized_results.csv"


def extract_cwe(value):
    """Verilen metinden CWE numarasını bulur."""

    if value is None:
        return ""

    if isinstance(value, dict):
        value = value.get("id", "")

    if isinstance(value, list):
        value = " ".join(str(item) for item in value)

    match = re.search(r"CWE-(\d+)", str(value), re.IGNORECASE)

    if match:
        return f"CWE-{match.group(1).zfill(3)}"

    return ""


def get_sample_id(file_path):
    """Dosya yolundan örnek kimliğini çıkarır."""

    filename = Path(file_path).name

    return filename


def normalize_bandit():
    results = []

    file_path = RAW_DIR / "bandit.json"

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    for finding in data.get("results", []):

        filename = finding.get("filename", "")

        issue_cwe = finding.get("issue_cwe", {})

        cwe = extract_cwe(issue_cwe)

        results.append({
            "Sample_ID": get_sample_id(filename),
            "File": filename,
            "Line": finding.get("line_number", ""),
            "Rule_ID": finding.get("test_id", ""),
            "CWE": cwe,
            "Severity": finding.get("issue_severity", ""),
            "Tool": "Bandit"
        })

    return results


def normalize_semgrep():
    results = []

    file_path = RAW_DIR / "semgrep.json"

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    for finding in data.get("results", []):

        filename = finding.get("path", "")

        extra = finding.get("extra", {})
        metadata = extra.get("metadata", {})

        cwe = extract_cwe(metadata.get("cwe"))

        if not cwe:
            cwe = extract_cwe(metadata.get("owasp", ""))

        results.append({
            "Sample_ID": get_sample_id(filename),
            "File": filename,
            "Line": finding.get("start", {}).get("line", ""),
            "Rule_ID": finding.get("check_id", ""),
            "CWE": cwe,
            "Severity": extra.get("severity", ""),
            "Tool": "Semgrep"
        })

    return results


def main():

    bandit_results = normalize_bandit()
    semgrep_results = normalize_semgrep()

    all_results = bandit_results + semgrep_results

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "Sample_ID",
        "File",
        "Line",
        "Rule_ID",
        "CWE",
        "Severity",
        "Tool"
    ]

    with open(
        OUTPUT_PATH,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(all_results)

    print("Normalizasyon tamamlandı!")
    print(f"Bandit bulgu sayısı: {len(bandit_results)}")
    print(f"Semgrep bulgu sayısı: {len(semgrep_results)}")
    print(f"Toplam bulgu sayısı: {len(all_results)}")
    print(f"Çıktı: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()