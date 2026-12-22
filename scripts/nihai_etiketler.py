"""Referans etiketleri (data/labels_nihai.csv) oluşturur.

Kaynak:
- data/labels_insan.csv                              1. tur: kendi etiketlerim
- results/etiket_karsilastirma/ayrisan_kararlar.xlsx  ayrışan örneklerde kodu yeniden okuyarak verdiğim kararlar

Kural: ayrışan örneklerde nihai karar, diğerlerinde 1. tur etiketi kullanılır.
Yapay zekâ etiketleri (data/labels_yz.csv) referansa doğrudan girmez.

Biçim düzeltmeleri (kararları değiştirmez):
- CWE'ler bulgu dosyasıyla aynı biçime getirilir: CWE-078 (en az 3 hane).
- cwe/satir sütununa yazılan "belirsiz" boş bırakılır.
- Nihai gerekçesi yapay zekânın gerekçesiyle birebir aynı olan satırların başına
  "Yapay zekânın gerekçesine katılıyorum:" eklenir.
- DUZELTMELER sözlüğündeki değerler, Excel'e sonradan sözlü olarak bildirdiğim düzeltmelerdir.

Kullanım: python scripts/nihai_etiketler.py   (openpyxl gerekir)
"""
import csv
import re
from pathlib import Path

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
KARARLAR = ROOT / "results" / "etiket_karsilastirma" / "ayrisan_kararlar.xlsx"
ONEK = "Yapay zekânın gerekçesine katılıyorum: "

# 23 Aralık 2026: CWE-611_author_1'de karar belirsiz -> var değişti; "fikrim_degisti" hücresi "evet" olmalı.
DUZELTMELER = {("CWE-611_author_1", "fikrim_degisti"): "evet"}


def cwe(x):
    x = (x or "").strip()
    m = re.fullmatch(r"CWE-(\d+)", x, re.I)
    return f"CWE-{int(m.group(1)):03d}" if m else ("" if x.lower() in ("", "belirsiz", "yok") else x)


def bos(x):
    x = "" if x is None else str(x).strip()
    return "" if x.lower() in ("belirsiz", "yok") else x


def main():
    with (ROOT / "data" / "labels_insan.csv").open(newline="", encoding="utf-8") as f:
        insan = list(csv.DictReader(f))

    sayfa = openpyxl.load_workbook(KARARLAR)["kararlar"]
    basliklar = [c.value for c in sayfa[1]]
    kararlar = {}
    for r in sayfa.iter_rows(min_row=2, values_only=True):
        d = dict(zip(basliklar, ["" if v is None else str(v).strip() for v in r]))
        for (sid, alan), deger in DUZELTMELER.items():
            if d["sample_id"] == sid:
                d[alan] = deger
        kararlar[d["sample_id"]] = d

    cikti = []
    for h in insan:
        sid = h["sample_id"]
        satir = {"sample_id": sid, "securityeval_cwe": sid.split("_")[0]}
        if sid in kararlar:
            k = kararlar[sid]
            gerekce = k["NIHAI_gerekce"]
            if gerekce == k["yz_gerekce"]:
                gerekce = ONEK + gerekce
            satir.update(acik=k["NIHAI_acik"].lower(), etiket_cwe=cwe(k["NIHAI_cwe"]),
                         satir=bos(k["NIHAI_satir"]), gerekce=gerekce,
                         kaynak="ayrışma sonrası kararım", ilk_tur_acik=h["acik"],
                         fikrim_degisti=k["fikrim_degisti"].lower())
        else:
            satir.update(acik=h["acik"], etiket_cwe=cwe(h["cwe"]), satir=bos(h["satir"]),
                         gerekce=h["gerekce"], kaynak="1. tur (iki tur aynı)",
                         ilk_tur_acik=h["acik"], fikrim_degisti="")
        if satir["acik"] not in ("var", "yok", "belirsiz"):
            raise SystemExit(f"Geçersiz karar: {sid} = {satir['acik']}")
        cikti.append(satir)

    with (ROOT / "data" / "labels_nihai.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(cikti[0]))
        w.writeheader()
        w.writerows(cikti)
    say = {s: sum(r["acik"] == s for r in cikti) for s in ("var", "yok", "belirsiz")}
    print(f"data/labels_nihai.csv: {len(cikti)} örnek | {say} | "
          f"ayrışma kararı {len(kararlar)}, fikri değişen {sum(r['fikrim_degisti'] == 'evet' for r in cikti)}")


if __name__ == "__main__":
    main()
