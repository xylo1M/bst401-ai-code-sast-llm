"""Ön deneydeki p/python sonucu ile sabitlenen kural setini aynı 30 örnekte karşılaştırır.

Girdi : results/raw/semgrep.json (26 Kasım, p/python), samples/, data/labels_nihai.csv
Çıktı : results/kural_seti_karsilastirma/semgrep.json, bandit.json, ozet.txt
Ön deney sonuçlarını (results/raw, results/processed) değiştirmez.

Kullanım: python scripts/kural_seti_karsilastir.py   (önce ana_0_kural_seti.py)
"""
import json
from pathlib import PureWindowsPath

from ana_3_tara import tara
from ana_ortak import ROOT, csv_oku, goster

CIKTI = ROOT / "results" / "kural_seti_karsilastirma"


def main():
    eski_ham = json.loads((ROOT / "results" / "raw" / "semgrep.json").read_text(encoding="utf-8"))["results"]
    eski = {(PureWindowsPath(x["path"]).stem, x["start"]["line"], x["check_id"]) for x in eski_ham}
    uyarilar, _ = tara(ROOT / "samples", CIKTI)
    yeni = {(u["sample_id"], u["satir"], u["kural"]) for u in uyarilar if u["arac"] == "Semgrep"}
    etiket = {r["sample_id"]: r["acik"] for r in csv_oku(ROOT / "data" / "labels_nihai.csv")}
    satirlar = [f"p/python (26 Kasım 2026)      : {len(eski)} uyarı",
                f"Sabitlenen python/security    : {len(yeni)} uyarı",
                f"İkisinde de olan              : {len(eski & yeni)}",
                f"Yalnız p/python'da olan       : {len(eski - yeni)}", "",
                "Örnek düzeyi (belirsiz hariç)"]
    for ad, kume in (("p/python", eski), ("sabitlenen", yeni)):
        poz = {s for s, _, _ in kume}
        say = lambda deger, uyarili: sum(e == deger and (s in poz) == uyarili for s, e in etiket.items())
        satirlar.append(f"  {ad:11} TP {say('var', True):2} FP {say('yok', True):2} "
                        f"FN {say('var', False):2} TN {say('yok', False):2}")
    satirlar += ["", "Yeni gelen uyarılar"] + [f"  {s} satır {n}: {k}" for s, n, k in sorted(yeni - eski)]
    (CIKTI / "ozet.txt").write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    print("\n".join(satirlar))
    print(f"\nYazıldı: {goster(CIKTI)}")


if __name__ == "__main__":
    main()
