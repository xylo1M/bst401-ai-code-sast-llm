import csv
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent

LABELS_FILE = PROJECT_DIR / "data" / "manual_labels.csv"
RESULTS_FILE = PROJECT_DIR / "results" / "normalized_results.csv"

METRICS_OUTPUT = PROJECT_DIR / "results" / "metrics_by_tool.csv"
PREDICTIONS_OUTPUT = PROJECT_DIR / "results" / "sample_level_predictions.csv"


def read_csv(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


# Manuel etiketleri oku
labels = read_csv(LABELS_FILE)

# Araçların normalize edilmiş bulgularını oku
results = read_csv(RESULTS_FILE)

# Belirsiz örnekleri değerlendirme dışında bırak
valid_labels = {
    row["Sample_ID"]: row["Manual_Vulnerable"]
    for row in labels
    if row["Manual_Vulnerable"] in ["Evet", "Hayır"]
}

tools = ["Bandit", "Semgrep"]

# Örnek bazında araç tahminlerini oluştur
predictions = []

for sample_id, manual_label in valid_labels.items():

    row = {
        "Sample_ID": sample_id,
        "Manual_Label": manual_label
    }

    for tool in tools:
        detected = any(
            result["Tool"].strip().lower() == tool.lower()
            and Path(result["File"]).name == sample_id
            for result in results
        )

        row[tool] = "Evet" if detected else "Hayır"

    predictions.append(row)


# Örnek bazında tahminleri kaydet
with open(PREDICTIONS_OUTPUT, "w", encoding="utf-8-sig", newline="") as file:
    fieldnames = ["Sample_ID", "Manual_Label", "Bandit", "Semgrep"]
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(predictions)


# Performans metriklerini hesapla
metrics = []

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

    accuracy = (TP + TN) / (TP + FP + FN + TN)

    metrics.append({
        "Tool": tool,
        "TP": TP,
        "FP": FP,
        "FN": FN,
        "TN": TN,
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1_Score": round(f1, 4),
        "Accuracy": round(accuracy, 4)
    })


# Metrikleri CSV dosyasına kaydet
with open(METRICS_OUTPUT, "w", encoding="utf-8-sig", newline="") as file:
    fieldnames = [
        "Tool", "TP", "FP", "FN", "TN",
        "Precision", "Recall", "F1_Score", "Accuracy"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(metrics)


# Sonuçları ekrana yazdır
print("\n" + "=" * 65)
print("BANDIT VE SEMGREP PERFORMANS DEGERLENDIRMESI")
print("=" * 65)

print(f"\nDeğerlendirilen örnek sayısı: {len(valid_labels)}")
print(f"Belirsiz örnek sayısı: {len(labels) - len(valid_labels)}")

for result in metrics:
    print(f"\nARAÇ: {result['Tool']}")
    print("-" * 40)
    print(f"TP:        {result['TP']}")
    print(f"FP:        {result['FP']}")
    print(f"FN:        {result['FN']}")
    print(f"TN:        {result['TN']}")
    print(f"Precision: {result['Precision']}")
    print(f"Recall:    {result['Recall']}")
    print(f"F1 Score:  {result['F1_Score']}")
    print(f"Accuracy:  {result['Accuracy']}")

print("\nDosyalar kaydedildi:")
print(METRICS_OUTPUT)
print(PREDICTIONS_OUTPUT)