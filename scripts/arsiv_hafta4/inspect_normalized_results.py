import csv
from collections import defaultdict

file_path = "results/normalized_results.csv"

with open(file_path, "r", encoding="utf-8-sig") as file:
    rows = list(csv.DictReader(file))

results = defaultdict(list)

for row in rows:
    results[row["Tool"]].append(row)

for tool, findings in results.items():
    print("\n" + "=" * 70)
    print(f"ARAÇ: {tool}")
    print("=" * 70)

    for row in findings:
        print(
            f"Örnek: {row['Sample_ID']} | "
            f"Satır: {row['Line']} | "
            f"Kural: {row['Rule_ID']} | "
            f"CWE: {row['CWE']} | "
            f"Önem: {row['Severity']}"
        )

    print(f"\nToplam bulgu: {len(findings)}")

print("\n" + "=" * 70)
print("ÖRNEK BAZINDA TESPİT SAYILARI")
print("=" * 70)

sample_counts = defaultdict(lambda: defaultdict(int))

for row in rows:
    sample_counts[row["Sample_ID"]][row["Tool"]] += 1

for sample_id in sorted(sample_counts):
    print(
        f"{sample_id} | "
        f"Bandit: {sample_counts[sample_id]['Bandit']} | "
        f"Semgrep: {sample_counts[sample_id]['Semgrep']}"
    )