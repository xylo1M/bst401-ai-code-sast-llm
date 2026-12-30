"""Ana deney, adım 5: her uyarı için insan kararı (doğru mu, yanlış alarm mı).

Koşul C uyarıları tek tek doğruladığı için ölçüm birimi uyarıdır. Örnek düzeyi yeterli değildir:
bir kodda gerçek bir açık varken araç bambaşka, önemsiz bir şeye uyarı vermiş olabilir.

Referans etiketler (labels_nihai.csv) commit'lenmeden çalışmaz: uyarıların ayrıntısını görmek, ayrışan
örneklerde vereceğim kararı etkilememelidir. Sıra: ana_4 -> 2. tur -> karsilastir.py -> bu adım.

Kullanım:
    python scripts/ana_5_uyari_karari.py --parti 1            # Excel tablosunu oluşturur
    python scripts/ana_5_uyari_karari.py --parti 1 --bitir    # denetler, CSV'ye çevirir
Çıktı: data/ana_deney/parti<N>/uyari_kararlari.xlsx ve uyari_kararlari.csv
"""
from collections import Counter

from ana_ortak import (commit_sart, csv_oku, csv_yaz, excel_oku, excel_yaz, goster, parti_oku,
                       sonuc_klasoru, veri_klasoru, yazi)

KARARLAR = ["dogru", "yanlis_alarm", "belirsiz"]
GENISLIK = {"uyari_no": 10, "sample_id": 11, "etiketim": 18, "arac": 9, "kural": 34, "cwe": 10, "satir": 7,
            "kod_satiri": 50, "mesaj": 60, "karar": 14, "aciklama": 50}
YONERGE = [
    "Her uyarı için soru: uyarının söylediği zayıflık, bu kodda ve gösterdiği yerde gerçekten bir güvenlik sorunu mu?",
    "dogru: evet, sorun kodda gösterilebiliyor. Uyarının CWE'si benim etiketimden farklı olabilir; önemli olan söylediği sorunun var olması.",
    "yanlis_alarm: uyarının söylediği sorun bu kodda yok (ör. veri sabit, girdi doğrulanmış, sorgu parametreli).",
    "belirsiz: karar için kodda yeterli bilgi yok.",
    "Kodda başka bir açık olması uyarıyı doğru yapmaz: SSRF olan kodda 'timeout yok' uyarısı kendi başına değerlendirilir.",
    "Yalnız import satırını gösteren bilgi uyarıları (B403, B404 gibi): modül bu kodda açık oluşturacak biçimde kullanılıyorsa dogru, değilse yanlis_alarm.",
    "etiketim sütunu referans etiketimdir (1. tur ve gerekçe görülmeden verdiğim ayrışma kararları); burada değiştirilmez.",
    "aciklama: yanlis_alarm ve belirsiz için bir cümle gerekçe zorunlu.",
]


def main():
    a = parti_oku(__doc__, ("--bitir", "doldurulan tabloyu denetler ve CSV'ye çevirir"))
    klasor = veri_klasoru(a.parti)
    etiket_yolu, tablo = klasor / "labels_nihai.csv", klasor / "uyari_kararlari.xlsx"
    uyari_yolu = sonuc_klasoru(a.parti) / "uyarilar.csv"
    if not uyari_yolu.exists():
        raise SystemExit(f"Önce: python scripts/ana_3_tara.py --parti {a.parti}")
    if not etiket_yolu.exists():
        raise SystemExit(f"Önce: python scripts/karsilastir.py --parti {a.parti} (sonra --bitir ve commit)")
    commit_sart(etiket_yolu, "Referans etiketler uyarılar görülmeden önce commit'lenmeli.")
    uyarilar = csv_oku(uyari_yolu)
    if not a.bitir:
        etiket = {r["sample_id"]: f"{r['acik']} {r['etiket_cwe']} {r['satir']}".strip() for r in csv_oku(etiket_yolu)}
        for u in uyarilar:
            kod = (klasor / "kodlar" / f"{u['sample_id']}.py").read_text(encoding="utf-8").splitlines()
            u["etiketim"] = etiket[u["sample_id"]]
            u["kod_satiri"] = kod[int(u["satir"]) - 1].strip()
        excel_yaz(tablo, "uyarilar", uyarilar, GENISLIK, {"karar", "aciklama"}, {"karar": KARARLAR}, YONERGE)
        print(f"Oluşturuldu: {goster(tablo)} ({len(uyarilar)} uyarı). Önce 'yonerge' sayfasını okuyun.")
        return

    if not tablo.exists():
        raise SystemExit(f"{goster(tablo)} yok. Önce bu komutu --bitir olmadan çalıştırın.")
    satirlar, hatalar = [], []
    for r in excel_oku(tablo, "uyarilar"):
        karar, aciklama = yazi(r["karar"]).lower(), yazi(r["aciklama"])
        if karar not in KARARLAR:
            hatalar.append(f"{r['uyari_no']}: karar boş ya da geçersiz")
        elif karar != "dogru" and not aciklama:
            hatalar.append(f"{r['uyari_no']}: {karar} için aciklama gerekli")
        satirlar.append({"uyari_no": r["uyari_no"], "sample_id": r["sample_id"], "karar": karar, "aciklama": aciklama})
    if {r["uyari_no"] for r in satirlar} != {u["uyari_no"] for u in uyarilar}:
        hatalar.append("Tablodaki uyarılar uyarilar.csv ile aynı değil")
    if hatalar:
        raise SystemExit("CSV yazılmadı. Düzeltilecekler:\n  " + "\n  ".join(hatalar))
    csv_yaz(klasor / "uyari_kararlari.csv", satirlar)
    print(f"{len(satirlar)} karar: {dict(Counter(r['karar'] for r in satirlar))}")
    print(f"Yazıldı: {goster(klasor / 'uyari_kararlari.csv')}\nŞimdi commit'leyin; Koşul C commit'i denetler.")


if __name__ == "__main__":
    main()
