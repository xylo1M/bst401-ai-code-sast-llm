import csv
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent

LABELS_FILE = PROJECT_DIR / "data" / "manual_labels.csv"
RESULTS_FILE = PROJECT_DIR / "results" / "normalized_results.csv"

OUTPUT_FILE = PROJECT_DIR / "results" / "cwe_level_predictions.csv"

# Bandit kurallarının CWE eşleştirmeleri
BANDIT_CWE_MAP = {
    "B301": "CWE-502",
    "B602": "CWE-078",
    "B605": "CWE-078",
    "B701": "CWE-079",
    "B608": "CWE-089",
    "B307": "CWE-095",
    "B105": "CWE-259",
    "B106": "CWE-798",
    "B413": "CWE-327",
    "B306": "CWE-377",
}


def read_csv(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


labels = read_csv(LABELS_FILE)
results = read_csv(RESULTS_FILE)

# Belirsiz örnekleri dışarıda bırak
valid_labels = {
    row["Sample_ID"]: row
    for row in labels
    if row["Manual_Vulnerable"] in ["Evet", "Hayır"]
}

tools = ["Bandit", "Semgrep"]

predictions = []

for sample_id, label in valid_labels.items():

    manual_cwe = label["Manual_CWE"].strip()

    row = {
        "Sample_ID": sample_id,
        "Manual_CWE": manual_cwe,
        "Manual_Label": label["Manual_Vulnerable"]
    }

    for tool in tools:

        detected_cwes = set()

        for result in results:

            if (
                result["Tool"].strip().lower() != tool.lower()
                or Path(result["File"]).name != sample_id
            ):
                continue

            rule_id = result["Rule_ID"].strip()
            detected_cwe = result["CWE"].strip()

            if tool == "Bandit":
                detected_cwe = BANDIT_CWE_MAP.get(rule_id, "")

            if detected_cwe:
                detected_cwes.add(detected_cwe)

        row[f"{tool}_Detected_CWE"] = ";".join(sorted(detected_cwes))

        # Beklenen CWE doğru şekilde tespit edilmiş mi?
        row[tool] = (
            "Evet"
            if manual_cwe and manual_cwe in detected_cwes
            else "Hayır"
        )

    predictions.append(row)


# Örnek bazında CWE tahminlerini kaydet
with open(OUTPUT_FILE, "w", encoding="utf-8-sig", newline="") as file:

    fieldnames = [
        "Sample_ID",
        "Manual_CWE",
        "Manual_Label",
        "Bandit_Detected_CWE",
        "Bandit",
        "Semgrep_Detected_CWE",
        "Semgrep"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(predictions)


# Doğru CWE tespit performansı
print("\n" + "=" * 65)
print("CWE TURU BAZLI DEGERLENDIRME")
print("=" * 65)

for tool in tools:

    TP = FP = FN = TN = 0

    for row in predictions:

        actual = row["Manual_Label"] == "Evet"
        predicted = row[tool] == "Evet"

        if actual and predicted:
            TP += 1
        elif not actual and predicted:
            FP += 1
        elif actual and not predicted:
            FN += 1
        else:
            TN += 1

    precision = TP / (TP + FP) if TP + FP else 0
    recall = TP / (TP + FN) if TP + FN else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0
    )

    print(f"\nARAÇ: {tool}")
    print("-" * 40)
    print(f"TP: {TP}")
    print(f"FP: {FP}")
    print(f"FN: {FN}")
    print(f"TN: {TN}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall: {recall:.4f}")
    print(f"F1-Score: {f1:.4f}")

print("\nSonuç dosyası:", OUTPUT_FILE)