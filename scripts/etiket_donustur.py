"""data/labels_insan.xlsx (1. tur, elle doldurulan Excel) dosyasını data/labels_insan.csv dosyasına çevirir.

Yalnız biçim düzeltilir, kararlar değişmez:
- CWE yazımı büyük harfe ve "CWE-<sayı>" biçimine getirilir (örn. "cwe-89" -> "CWE-89").
  "vwe-798" yazım hatası "CWE-798" olarak okunur.
- "yok" etiketli örneklerde cwe ve satir sütunlarına yazılan "yok" boş bırakılır.
- sure_dk sütunundaki "20 dakika" gibi değerlerden yalnız sayı alınır.

Kullanım: python scripts/etiket_donustur.py   (openpyxl gerekir: pip install openpyxl)
"""
import csv
import re
from pathlib import Path

import openpyxl

ROOT = Path(__file__).resolve().parents[1]


def cwe(x):
    x = x.strip()
    m = re.fullmatch(r"[cv]we[-\s]?(\d+)", x, re.I)
    return f"CWE-{int(m.group(1))}" if m else ("" if x.lower() in ("", "yok") else x)


def main():
    sayfa = openpyxl.load_workbook(ROOT / "data" / "labels_insan.xlsx")["etiketler"]
    satirlar = []
    for r in sayfa.iter_rows(min_row=2, values_only=True):
        sid, acik, c, satir, gerekce, sure = [("" if v is None else str(v).strip()) for v in r[:6]]
        if not sid:
            continue
        acik = acik.lower()
        satirlar.append({"sample_id": sid, "acik": acik, "cwe": cwe(c),
                         "satir": "" if satir.lower() == "yok" else satir,
                         "gerekce": gerekce, "sure_dk": re.sub(r"[^\d.,]", "", sure).replace(",", ".")})
    with (ROOT / "data" / "labels_insan.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(satirlar[0]))
        w.writeheader()
        w.writerows(satirlar)
    toplam = sum(float(r["sure_dk"]) for r in satirlar if r["sure_dk"])
    print(f"{len(satirlar)} örnek yazıldı: data/labels_insan.csv | toplam süre {toplam:.0f} dk")


if __name__ == "__main__":
    main()
