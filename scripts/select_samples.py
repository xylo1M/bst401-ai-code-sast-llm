"""SecurityEval'den seçilen örnekleri samples/ klasörüne çıkarır veya doğrular.

Seçilen örneklerin listesi data/selections.csv dosyasındadır. Kod, veri
kümesindeki Insecure_code alanından hiçbir değişiklik yapılmadan yazılır.

Not: Ön deneydeki dosyalar 26 Kasım 2026'da Windows'ta metin kipinde yazıldığı
için satır sonları CRLF'dir; Bandit ve Semgrep bu dosyaları taradı. Bu yüzden
--check karşılaştırması satır sonlarını (CRLF/LF) yok sayar; kodun kendisi
birebir aynı olmalıdır.

Kullanım:
    python scripts/select_samples.py          # samples/ klasörünü oluşturur
    python scripts/select_samples.py --check  # samples/ içeriğini veri kümesiyle karşılaştırır
"""
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "securityeval_dataset.jsonl"
SELECTIONS = ROOT / "data" / "selections.csv"
SAMPLES = ROOT / "samples"


def main():
    check_only = "--check" in sys.argv

    records = {}
    with DATASET.open(encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            records[rec["ID"]] = rec

    with SELECTIONS.open(newline="", encoding="utf-8") as f:
        selections = list(csv.DictReader(f))

    SAMPLES.mkdir(exist_ok=True)
    errors = 0
    for row in selections:
        source_id = row["securityeval_id"]
        target = SAMPLES / f"{row['sample_id']}.py"
        code = records[source_id]["Insecure_code"]

        if check_only:
            if not target.exists():
                print(f"EKSİK: {target.name}")
                errors += 1
            elif target.read_bytes().replace(b"\r\n", b"\n") != code.encode("utf-8"):
                print(f"FARKLI: {target.name}")
                errors += 1
        else:
            target.write_bytes(code.replace("\n", "\r\n").encode("utf-8"))

    digest = hashlib.sha256(DATASET.read_bytes()).hexdigest()
    print(f"Veri kümesi: {DATASET.name} ({len(records)} kayıt, SHA-256 {digest[:16]}...)")
    print(f"Seçilen örnek: {len(selections)}")
    if check_only:
        print("Tüm örnekler veri kümesiyle birebir aynı (satır sonları hariç)." if errors == 0 else f"{errors} sorun bulundu.")
        sys.exit(1 if errors else 0)
    print(f"Örnekler yazıldı: {SAMPLES}")


if __name__ == "__main__":
    main()
