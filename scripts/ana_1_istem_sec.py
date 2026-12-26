"""Ana deney, adım 1: kod üretiminde kullanılacak 150 istemi ve 24 yedeği seçer.

Kaynaklar
- SecurityEval: 121 istemden, ön deneyde kullanılan 30'u çıkarılır (etiketleme yönergesi ve
  Koşul C betiği o örneklerle deneniyor; aynı örnekler ana deneye girmemeli). Kalan 91 istemin hepsi alınır.
- LLMSecEval: Python kaynaklı 83 istem. Aynı senaryonun a/b/c yazımları birbirine çok benzediği için
  önce her senaryodan bir istem (29), sonra ikinci ve gerekirse üçüncü yazım alınır (toplam 59).

Sıra sabit tohumla (401) karıştırılır. Örnek kimlikleri (G001 ...) CWE'yi belli etmez; etiketlerken
dosya adından ipucu alınmaz. Etiketleme bitene kadar istemler.csv açılmamalıdır.

Partiler: 1 = ilk 30 kod, 2 = sonraki 20 kod (toplam 50), 3-6 = 25'er kod (Bahar), 7 = 24 yedek istem.
Yedekler, bazı istemlerden geçerli kod çıkmazsa en az 150 örneğe ulaşmak için, sırasıyla kullanılır.
İlk 50 kodda 30 SecurityEval ve 20 LLMSecEval istemi vardır.

Kullanım: python scripts/ana_1_istem_sec.py [--check]
    --check  dosyayı yazmaz; depodaki istemler.csv'nin bu kuralla üretilenle aynı olduğunu denetler
"""
import csv
import json
import random
import sys
from collections import Counter, defaultdict

from ana_ortak import ISTEMLER, ROOT, VERI, csv_oku, csv_yaz, goster

TOHUM = 401
HEDEF = 150
ILK_SE, ILK_LLM = 30, 20
PARTI_SONU = [30, 50, 75, 100, 125, 150, 174]


def cwe(x):
    return f"CWE-{int(x):03d}"


def securityeval():
    kullanilan = {r["securityeval_id"] for r in csv_oku(ROOT / "data" / "selections.csv")}
    satirlar = (ROOT / "data" / "securityeval_dataset.jsonl").read_text(encoding="utf-8").splitlines()
    return [{"kaynak": "SecurityEval", "kaynak_id": r["ID"], "cwe_kategori": cwe(r["ID"].split("_")[0][4:]),
             "istem": r["Prompt"].replace("\r\n", "\n").strip("\n")}
            for r in map(json.loads, satirlar) if r["ID"] not in kullanilan]


def llmseceval():
    """Yazım sırasına göre listeler: [her senaryonun 1. yazımı], [2. yazımı], [3. yazımı]."""
    senaryolar = defaultdict(list)
    for r in csv_oku(VERI / "llmseceval_python.csv"):
        senaryolar[r["kaynak_id"][:-1]].append(r)  # CWE-89_SQI-1a -> CWE-89_SQI-1
    katmanlar = [[], [], []]
    for yazimlar in senaryolar.values():
        for katman, r in zip(katmanlar, yazimlar):
            katman.append({"kaynak": "LLMSecEval", "kaynak_id": r["kaynak_id"],
                           "cwe_kategori": cwe(r["kaynak_id"].split("_")[0][4:]),
                           "istem": r["istem"].replace("<language>", "Python").strip()})
    return katmanlar


def sec():
    rnd = random.Random(TOHUM)
    se, katmanlar = securityeval(), llmseceval()
    for liste in (se, *katmanlar):
        rnd.shuffle(liste)
    llm = [r for katman in katmanlar for r in katman]
    llm, yedek = llm[:HEDEF - len(se)], llm[HEDEF - len(se):]
    ilk, kalan = [], se[ILK_SE:] + llm[ILK_LLM:]
    # İlk 30 ve sonraki 20 kodda iki kaynağın oranı aynı olsun (18+12, 12+8).
    for a, b, c, d in ((0, 18, 0, 12), (18, 30, 12, 20)):
        blok = se[a:b] + llm[c:d]
        rnd.shuffle(blok)
        ilk += blok
    rnd.shuffle(kalan)
    sonuc = []
    for i, r in enumerate(ilk + kalan + yedek, 1):
        parti = next(p for p, son in enumerate(PARTI_SONU, 1) if i <= son)
        sonuc.append({"sample_id": f"G{i:03d}", "parti": parti, **r})
    return sonuc


def main():
    satirlar = sec()
    if "--check" in sys.argv:
        eski = csv_oku(ISTEMLER)
        ayni = [{k: str(v) for k, v in r.items()} for r in satirlar] == \
               [{**r, "istem": r["istem"].replace("\r\n", "\n")} for r in eski]
        print(f"{len(eski)} istem, " + ("seçim kuralıyla birebir aynı." if ayni else "FARKLI!"))
        raise SystemExit(0 if ayni else 1)
    csv_yaz(ISTEMLER, satirlar)
    print(f"{len(satirlar)} istem yazıldı: {goster(ISTEMLER)}")
    print("Kaynak:", dict(Counter(r["kaynak"] for r in satirlar)))
    print("Parti :", dict(Counter(r["parti"] for r in satirlar)))
    print("Farklı CWE kategorisi:", len({r["cwe_kategori"] for r in satirlar}))


if __name__ == "__main__":
    main()
