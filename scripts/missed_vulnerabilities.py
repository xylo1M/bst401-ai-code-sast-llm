import csv
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent

LABELS_FILE = PROJECT_DIR / "data" / "manual_labels.csv"
RESULTS_FILE = PROJECT_DIR / "results" / "normalized_results.csv"

OUTPUT_FILE = PROJECT_DIR / "results" / "missed_vulnerabilities.csv"

TOOLS = ["Bandit", "Semgrep"]


def read_csv(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


labels = read_csv(LABELS_FILE)
results = read_csv(RESULTS_FILE)

missed = []

# Yalnızca manuel olarak güvenlik açığı bulunduğu
# doğrulanan örnekleri incele.
for label in labels:

    if label["Manual_Vulnerable"] != "Evet":
        continue

    sample_id = label["Sample_ID"]
    expected_cwe = label["Manual_CWE"].strip()

    for tool in TOOLS:

        findings = [
            result for result in results
            if result["Tool"].strip().lower() == tool.lower()
            and Path(result["File"]).name == sample_id
        ]

        # Aracın beklenen CWE'yi tespit edip etmediğini kontrol et.
        detected_cwes = set()

        for finding in findings:
            detected_cwe = finding["CWE"].strip()

            # Bandit için bilinen kural eşleştirmeleri.
            if tool == "Bandit":
                bandit_map = {
                    "B301": "CWE-502",
                    "B602": "CWE-078",
                    "B605": "CWE-078",
                    "B701": "CWE-079",
                    "B608": "CWE-089",
                    "B307": "CWE-095",
                    "B105": "CWE-259",
                    "B413": "CWE-327",
                    "B306": "CWE-377",
                }

                detected_cwe = bandit_map.get(
                    finding["Rule_ID"].strip(), ""
                )

            if detected_cwe:
                detected_cwes.add(detected_cwe)

        if expected_cwe not in detected_cwes:

            if not findings:
                finding_details = "Bulgu üretilmedi"
            else:
                finding_details = " | ".join(
                    f"{item['Rule_ID']} / "
                    f"{item['CWE'] or 'CWE belirtilmemiş'} / "
                    f"Satır {item['Line']}"
                    for item in findings
                )

            missed.append({
                "Sample_ID": sample_id,
                "Expected_CWE": expected_cwe,
                "Tool": tool,
                "Detected_CWEs": ";".join(sorted(detected_cwes)),
                "Other_Findings": finding_details,
                "Manual_Line": label["Manual_Line"]
            })


# Sonuçları CSV dosyasına kaydet.
fieldnames = [
    "Sample_ID",
    "Expected_CWE",
    "Tool",
    "Detected_CWEs",
    "Other_Findings",
    "Manual_Line"
]

with open(OUTPUT_FILE, "w", encoding="utf-8-sig", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(missed)


# Sonuçları ekrana yazdır.
print("\n" + "=" * 75)
print("TESPIT EDILEMEYEN GUVENLIK ACIKLARI")
print("=" * 75)

for tool in TOOLS:

    tool_missed = [
        item for item in missed
        if item["Tool"] == tool
    ]

    print(f"\nARAÇ: {tool}")
    print("-" * 60)

    for item in tool_missed:
        print(f"Örnek: {item['Sample_ID']}")
        print(f"Beklenen CWE: {item['Expected_CWE']}")
        print(f"Diğer bulgular: {item['Other_Findings']}")
        print("-" * 40)

    print(f"Kaçırılan örnek sayısı: {len(tool_missed)}")

print("\nToplam kayıt:", len(missed))
print("Sonuç dosyası:", OUTPUT_FILE)
