"""1. tur (insan) ve 2. tur (yapay zekâ) etiketlerini karşılaştırır.

Girdi : data/labels_insan.csv, data/labels_yz.csv  (sütunlar: sample_id, acik, cwe, satir, gerekce)
Çıktı : results/etiket_karsilastirma/ozet.txt
        results/etiket_karsilastirma/ayrisanlar.csv  (her ayrışma için nihai karar ve gerekçe sütunları boş gelir)
        results/etiket_karsilastirma/yon.csv  ayrışmada nihai kararın hangi yöne gittiği (labels_nihai.csv varsa)

Kullanım: python scripts/karsilastir.py             # ön deney
          python scripts/karsilastir.py --parti 1   # ana deney partisi
              girdi data/ana_deney/parti1/, çıktı results/ana_deney/parti1/etiket_karsilastirma/
"""
import argparse
import csv
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SINIFLAR = ["var", "yok", "belirsiz"]


def oku(yol):
    with yol.open(newline="", encoding="utf-8-sig") as f:
        return {r["sample_id"]: r for r in csv.DictReader(f)}


def cwe(x):
    """'CWE-089', 'cwe-89', 'CWE-89' değerlerini aynı biçime getirir."""
    x = (x or "").strip().upper().replace("CWE-", "")
    return f"CWE-{int(x)}" if x.isdigit() else x


def kappa(a, b):
    """İki etiketleyici için Cohen's kappa."""
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in SINIFLAR) / (n * n)
    return po, pe, (po - pe) / (1 - pe) if pe < 1 else 1.0


def belirsizsiz_kappa(a, b):
    """İki tarafın da var/yok dediği örneklerde uyum ve kappa."""
    ciftler = [(x, y) for x, y in zip(a, b) if "belirsiz" not in (x, y)]
    x, y = [c[0] for c in ciftler], [c[1] for c in ciftler]
    po, pe, k = kappa(x, y)
    return sum(i == j for i, j in ciftler), len(ciftler), po, pe, k


def yon(ayrisan, nihai):
    """Her ayrışmada nihai karar yapay zekâya mı gitti, başka yöne mi, yoksa ilk karar mı korundu?"""
    satirlar = []
    for r in ayrisan:
        n = nihai[r["sample_id"]]
        if r["fark"] == "karar":
            ben, yz, son = r["insan_acik"].strip().lower(), r["yz_acik"].strip().lower(), n["acik"].strip().lower()
        else:
            ben, yz, son = cwe(r["insan_cwe"]), cwe(r["yz_cwe"]), cwe(n["etiket_cwe"])
        satirlar.append({"sample_id": r["sample_id"], "fark": r["fark"], "ilk_kararim": ben, "yapay_zeka": yz,
                         "nihai": son, "yon": "yapay zekâya" if son == yz else "ilk kararım" if son == ben else "başka yöne"})
    return satirlar


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--parti", type=int, help="ana deney partisi; verilmezse ön deney")
    parti = p.parse_args().parti
    girdi, OUT = ROOT / "data", ROOT / "results" / "etiket_karsilastirma"
    if parti:
        girdi = ROOT / "data" / "ana_deney" / f"parti{parti}"
        OUT = ROOT / "results" / "ana_deney" / f"parti{parti}" / "etiket_karsilastirma"
    insan, yz = oku(girdi / "labels_insan.csv"), oku(girdi / "labels_yz.csv")
    if set(insan) != set(yz):
        raise SystemExit(f"Örnek kümeleri farklı: {sorted(set(insan) ^ set(yz))}")
    ids = sorted(insan)
    a = [insan[i]["acik"].strip().lower() for i in ids]
    b = [yz[i]["acik"].strip().lower() for i in ids]
    po, pe, k = kappa(a, b)
    u, n2, po2, pe2, k2 = belirsizsiz_kappa(a, b)

    satirlar = [f"Örnek: {len(ids)}",
                f"Ham uyum (var/yok/belirsiz): {sum(x == y for x, y in zip(a, b))}/{len(ids)} ({po:.3f})",
                f"Beklenen uyum: {pe:.3f}",
                f"Cohen's kappa: {k:.3f}",
                f"Belirsizler hariç: uyum {u}/{n2} ({po2:.3f}), beklenen {pe2:.3f}, kappa {k2:.3f}", "",
                "Karışıklık tablosu (satır: insan, sütun: yapay zekâ)",
                "          " + "".join(f"{s:>10}" for s in SINIFLAR)]
    for s in SINIFLAR:
        satirlar.append(f"{s:>10}" + "".join(f"{sum(x == s and y == t for x, y in zip(a, b)):>10}" for t in SINIFLAR))

    ikisi_var = [i for i in ids if insan[i]["acik"].strip().lower() == "var" == yz[i]["acik"].strip().lower()]
    cwe_ayni = [i for i in ikisi_var if cwe(insan[i]["cwe"]) == cwe(yz[i]["cwe"])]
    satirlar += ["", f"CWE uyumu (ikisinin de 'var' dediği örnekler): {len(cwe_ayni)}/{len(ikisi_var)}"]

    ayrisan = []
    for i in ids:
        h, m = insan[i], yz[i]
        karar_farkli = h["acik"].strip().lower() != m["acik"].strip().lower()
        cwe_farkli = i in ikisi_var and i not in cwe_ayni
        if karar_farkli or cwe_farkli:
            ayrisan.append({"sample_id": i, "fark": "karar" if karar_farkli else "cwe",
                            "insan_acik": h["acik"], "insan_cwe": h["cwe"], "insan_satir": h["satir"],
                            "insan_gerekce": h["gerekce"],
                            "yz_acik": m["acik"], "yz_cwe": m["cwe"], "yz_satir": m["satir"],
                            "yz_gerekce": m["gerekce"],
                            "nihai_acik": "", "nihai_cwe": "", "nihai_satir": "",
                            "fikrim_degisti": "", "nihai_gerekce": ""})
    satirlar += ["", f"Ayrışan örnek: {len(ayrisan)} (karar {sum(r['fark'] == 'karar' for r in ayrisan)}, "
                     f"yalnız CWE {sum(r['fark'] == 'cwe' for r in ayrisan)})"]
    satirlar += [f"  {r['sample_id']}: insan {r['insan_acik']} {r['insan_cwe']} | yz {r['yz_acik']} {r['yz_cwe']}"
                 for r in ayrisan]

    OUT.mkdir(parents=True, exist_ok=True)
    nihai_yolu = girdi / "labels_nihai.csv"
    if nihai_yolu.exists() and ayrisan:
        yonler = yon(ayrisan, oku(nihai_yolu))
        with (OUT / "yon.csv").open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(yonler[0]))
            w.writeheader()
            w.writerows(yonler)
        say = lambda *f: Counter(r["yon"] for r in yonler if r["fark"] in f)
        satirlar += ["", "Ayrışmada nihai kararın yönü",
                     f"{'':>10}{'yapay zekâya':>15}{'başka yöne':>13}{'ilk kararım':>13}{'toplam':>9}"]
        for ad, f in (("karar", ("karar",)), ("yalnız CWE", ("cwe",)), ("toplam", ("karar", "cwe"))):
            c = say(*f)
            satirlar.append(f"{ad:>10}{c['yapay zekâya']:>15}{c['başka yöne']:>13}{c['ilk kararım']:>13}{sum(c.values()):>9}")
    (OUT / "ozet.txt").write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    if ayrisan:
        with (OUT / "ayrisanlar.csv").open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(ayrisan[0]))
            w.writeheader()
            w.writerows(ayrisan)
    print("\n".join(satirlar))
    print(f"\nYazıldı: {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
