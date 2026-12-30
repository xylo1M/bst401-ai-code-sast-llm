"""Ön deneydeki p/python sonucu ile sabitlenen kural setini aynı 30 örnekte karşılaştırır.

Girdi : results/raw/semgrep.json (26 Kasım, p/python), samples/, data/labels_nihai.csv
Çıktı : results/kural_seti_karsilastirma/semgrep.json, bandit.json, ozet.txt
Ön deney sonuçlarını (results/raw, results/processed) değiştirmez.

Kullanım: python scripts/kural_seti_karsilastir.py            (önce ana_0_kural_seti.py)
          python scripts/kural_seti_karsilastir.py --tekrar   # başka bir bilgisayarda tekrar; çıktı tekrar/
              klasörüne yazılır ve ilk sonuçla uyarı uyarı karşılaştırılır
"""
import json
import platform
import sys
from datetime import datetime
from importlib.metadata import version
from pathlib import PureWindowsPath

from ana_3_tara import tara
from ana_ortak import ROOT, csv_oku, goster

CIKTI = ROOT / "results" / "kural_seti_karsilastirma"


def kume(uyarilar):
    return {(u["arac"], u["sample_id"], str(u["satir"]), u["kural"]) for u in uyarilar}


def ham_oku(klasor):
    """Kayıtlı ham çıktılardan (araç, örnek, satır, kural) kümesi."""
    b = json.loads((klasor / "bandit.json").read_text(encoding="utf-8"))["results"]
    s = json.loads((klasor / "semgrep.json").read_text(encoding="utf-8"))["results"]
    return {("Bandit", PureWindowsPath(x["filename"]).stem, str(x["line_number"]), x["test_id"]) for x in b} | \
           {("Semgrep", PureWindowsPath(x["path"]).stem, str(x["start"]["line"]),
            x["check_id"][x["check_id"].index("python."):]) for x in s}


def main():
    tekrar = "--tekrar" in sys.argv
    cikti = CIKTI / "tekrar" if tekrar else CIKTI
    eski_ham = json.loads((ROOT / "results" / "raw" / "semgrep.json").read_text(encoding="utf-8"))["results"]
    eski = {(PureWindowsPath(x["path"]).stem, x["start"]["line"], x["check_id"]) for x in eski_ham}
    uyarilar, _ = tara(ROOT / "samples", cikti)
    yeni = {(u["sample_id"], u["satir"], u["kural"]) for u in uyarilar if u["arac"] == "Semgrep"}
    etiket = {r["sample_id"]: r["acik"] for r in csv_oku(ROOT / "data" / "labels_nihai.csv")}
    satirlar = [f"p/python (26 Kasım 2026)      : {len(eski)} uyarı",
                f"Sabitlenen python/security    : {len(yeni)} uyarı",
                f"İkisinde de olan              : {len(eski & yeni)}",
                f"Yalnız p/python'da olan       : {len(eski - yeni)}", "",
                "Örnek düzeyi (belirsiz hariç)"]
    for ad, bulgu in (("p/python", eski), ("sabitlenen", yeni)):
        poz = {s for s, _, _ in bulgu}
        say = lambda deger, uyarili: sum(e == deger and (s in poz) == uyarili for s, e in etiket.items())
        satirlar.append(f"  {ad:11} TP {say('var', True):2} FP {say('yok', True):2} "
                        f"FN {say('var', False):2} TN {say('yok', False):2}")
    satirlar += ["", "Yeni gelen uyarılar"] + [f"  {s} satır {n}: {k}" for s, n, k in sorted(yeni - eski)]
    if tekrar:
        ilk, simdi = ham_oku(CIKTI), kume(uyarilar)
        satirlar = [f"Tekrar: {datetime.now().astimezone():%d.%m.%Y %H:%M}, {platform.system()} {platform.release()}, "
                    f"Python {platform.python_version()}, Semgrep {version('semgrep')}, Bandit {version('bandit')}",
                    f"İlk sonuçla karşılaştırma (araç, örnek, satır, kural): ilk {len(ilk)}, tekrar {len(simdi)}, "
                    f"ikisinde de olan {len(ilk & simdi)} -> " + ("BİREBİR AYNI" if ilk == simdi else "FARK VAR"),
                    *[f"  yalnız ilkinde  : {' '.join(x)}" for x in sorted(ilk - simdi)],
                    *[f"  yalnız tekrarda : {' '.join(x)}" for x in sorted(simdi - ilk)], ""] + satirlar
    (cikti / "ozet.txt").write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    print("\n".join(satirlar))
    print(f"\nYazıldı: {goster(cikti)}")


if __name__ == "__main__":
    main()
