import csv
from pathlib import Path
from collections import defaultdict

PROJECT_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = PROJECT_DIR / "results" / "cwe_level_predictions.csv"
OUTPUT_FILE = PROJECT_DIR / "results" / "cwe_comparison.csv"


def read_csv(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


data = read_csv(INPUT_FILE)

# Yalnızca güvenlik açığı olduğu doğrulanan örnekleri kullan.
positive_samples = [
    row for row in data
    if row["Manual_Label"] == "Evet"
]

# CWE türlerine göre sonuçları grupla.
cwe_results = defaultdict(lambda: {
    "Total": 0,
    "Bandit": 0,
    "Semgrep": 0,
    "Both": 0,
    "Neither": 0
})

for row in positive_samples:

    cwe = row["Manual_CWE"]

    bandit_found = row["Bandit"] == "Evet"
    semgrep_found = row["Semgrep"] == "Evet"

    result = cwe_results[cwe]

    result["Total"] += 1

    if bandit_found:
        result["Bandit"] += 1

    if semgrep_found:
        result["Semgrep"] += 1

    if bandit_found and semgrep_found:
        result["Both"] += 1

    if not bandit_found and not semgrep_found:
        result["Neither"] += 1


# Sonuçları CSV dosyasına kaydet.
output_rows = []

for cwe, result in sorted(cwe_results.items()):

    total = result["Total"]

    output_rows.append({
        "CWE": cwe,
        "Sample_Count": total,
        "Bandit_Detected": result["Bandit"],
        "Bandit_Recall": round(result["Bandit"] / total, 4),
        "Semgrep_Detected": result["Semgrep"],
        "Semgrep_Recall": round(result["Semgrep"] / total, 4),
        "Both_Detected": result["Both"],
        "Neither_Detected": result["Neither"]
    })


with open(OUTPUT_FILE, "w", encoding="utf-8-sig", newline="") as file:

    fieldnames = [
        "CWE",
        "Sample_Count",
        "Bandit_Detected",
        "Bandit_Recall",
        "Semgrep_Detected",
        "Semgrep_Recall",
        "Both_Detected",
        "Neither_Detected"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(output_rows)


# Ekrana yazdır.
print("\n" + "=" * 85)
print("CWE TURlerine GORE BANDIT - SEMGREP KARSILASTIRMASI")
print("=" * 85)

for row in output_rows:

    print(f"\nCWE: {row['CWE']}")
    print(f"Örnek sayısı: {row['Sample_Count']}")
    print(
        f"Bandit: {row['Bandit_Detected']} "
        f"({row['Bandit_Recall']:.2%})"
    )
    print(
        f"Semgrep: {row['Semgrep_Detected']} "
        f"({row['Semgrep_Recall']:.2%})"
    )
    print(f"İki aracın ortak tespiti: {row['Both_Detected']}")
    print(f"İki aracın da tespit edemediği: {row['Neither_Detected']}")

print("\nKarşılaştırma dosyası oluşturuldu:")
print(OUTPUT_FILE)