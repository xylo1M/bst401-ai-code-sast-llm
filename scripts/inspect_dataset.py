import json
import csv
from pathlib import Path
from collections import Counter

DATASET_PATH = Path("data/dataset.jsonl")
OUTPUT_PATH = Path("data/dataset_overview.csv")

records = []

with open(DATASET_PATH, "r", encoding="utf-8") as file:
    for line in file:
        if line.strip():
            records.append(json.loads(line))

cwe_counts = Counter()

with open(OUTPUT_PATH, "w", newline="", encoding="utf-8-sig") as file:
    writer = csv.writer(file)

    writer.writerow([
        "ID",
        "CWE",
        "Prompt",
        "Insecure_Code",
        "Kod_Satir_Sayisi"
    ])

    for record in records:
        code = record.get("Insecure_code", "")
        example_id = record.get("ID", "")
        cwe = example_id.split("_")[0]

        cwe_counts[cwe] += 1

        writer.writerow([
            example_id,
            cwe,
            record.get("Prompt", ""),
            code,
            len(code.splitlines())
        ])

print("Toplam örnek:", len(records))
print("\nCWE dağılımı:")

for cwe, count in sorted(cwe_counts.items()):
    print(f"{cwe}: {count} örnek")

print("\nİnceleme dosyası oluşturuldu:", OUTPUT_PATH)