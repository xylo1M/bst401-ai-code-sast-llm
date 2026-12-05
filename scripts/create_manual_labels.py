import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SELECTIONS_PATH = BASE_DIR / "data" / "selections.csv"
OUTPUT_PATH = BASE_DIR / "data" / "manual_labels.csv"

rows = []

with open(SELECTIONS_PATH, "r", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    for record in reader:
        rows.append({
            "Sample_ID": record["ID"],
            "Dataset_CWE": record["CWE"],
            "Manual_Vulnerable": "",
            "Manual_CWE": "",
            "Manual_Line": "",
            "Notes": ""
        })

fieldnames = [
    "Sample_ID",
    "Dataset_CWE",
    "Manual_Vulnerable",
    "Manual_CWE",
    "Manual_Line",
    "Notes"
]

with open(OUTPUT_PATH, "w", newline="", encoding="utf-8-sig") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print("Manuel etiketleme tablosu oluşturuldu.")
print(f"Toplam örnek: {len(rows)}")
print(f"Dosya: {OUTPUT_PATH}")