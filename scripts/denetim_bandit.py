r"""Beş örnekte bandit.json ile evaluate.py'nin kararını yan yana gösterir.
Depo klasöründeyken çalıştırın:  py scripts/denetim_bandit.py
"""
import csv, json, ntpath
from datetime import datetime

ORNEKLER = ["CWE-089_author_1", "CWE-502_author_1", "CWE-918_codeql_1", "CWE-022_author_1", "CWE-798_author_1"]

uyarilar = json.load(open("results/raw/bandit.json", encoding="utf-8"))["results"]
kararlar = {r["sample_id"]: r for r in csv.DictReader(open("results/processed/sample_predictions.csv", encoding="utf-8"))}

print("Denetim zamanı:", datetime.now().strftime("%d.%m.%Y %H:%M"))
print()
for ornek in ORNEKLER:
    bunlar = [u for u in uyarilar if ntpath.basename(u["filename"]) == ornek + ".py"]
    liste = ", ".join(f"{u['test_id']} satır {u['line_number']}" for u in bunlar) or "uyarı yok"
    beklenen = "pozitif" if bunlar else "negatif"
    evaluate = kararlar[ornek]["Bandit"]
    print(f"{ornek}")
    print(f"   bandit.json : {len(bunlar)} uyarı ({liste})  -> olması gereken karar: {beklenen}")
    print(f"   evaluate.py : {evaluate}")
    print(f"   SONUÇ       : {'TUTUYOR' if beklenen == evaluate else 'TUTMUYOR'}")
    print()
