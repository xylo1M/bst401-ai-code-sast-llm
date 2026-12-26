"""Ana deney, adım 6: Koşul C. Her statik analiz uyarısını Gemini'ye doğrulatır.

İstem ve yanıt biçimi 5 örneklik denemeyle aynıdır (scripts/kosul_c_deneme.py). Modele örnek kimliği,
CWE kategorisi, benim etiketim ve uyarı kararım gönderilmez.
Uyarı kararları commit'lenmeden çalışmaz: insan kararı, modelin yanıtı görülmeden verilmiş olmalı.

Çıktı   : results/ana_deney/parti<N>/kosul_c.jsonl (ham yanıtlar) ve kosul_c.csv
Kullanım: python scripts/ana_6_kosul_c.py --parti 1
"""
import gemini
from ana_ortak import commit_sart, csv_oku, csv_yaz, goster, parti_oku, sonuc_klasoru, veri_klasoru
from kosul_c_deneme import dogrula, ozetle


def main():
    a = parti_oku(__doc__)
    klasor, cikti = veri_klasoru(a.parti), sonuc_klasoru(a.parti)
    if not (cikti / "uyarilar.csv").exists():
        raise SystemExit(f"Önce: python scripts/ana_3_tara.py --parti {a.parti}")
    commit_sart(klasor / "uyari_kararlari.csv", "Uyarı kararlarınız modelin yanıtından önce commit'lenmeli.")
    kayitlar = dogrula(csv_oku(cikti / "uyarilar.csv"), klasor / "kodlar", cikti / "kosul_c.jsonl")
    ozet = ozetle(kayitlar, lambda k: {"uyari_no": k["uyari_no"]})
    csv_yaz(cikti / "kosul_c.csv", ozet)
    gemini.ozet_yazdir(ozet)
    print(f"Yazıldı: {goster(cikti / 'kosul_c.csv')}")


if __name__ == "__main__":
    main()
