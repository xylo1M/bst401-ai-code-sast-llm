"""Ana deney, adım 6: Koşul C. Her statik analiz uyarısını iki modelden birine doğrulatır.

    gemini   gemini-3.6-flash      (kodları üreten model)
    gpt-oss  openai/gpt-oss-120b   (başka bir geliştiricinin modeli, Groq üzerinden)

İki model de aynı uyarıları, aynı istemi ve aynı yanıt biçimini alır. İstem 5 örneklik denemeyle aynıdır
(scripts/kosul_c_deneme.py). Modele örnek kimliği, CWE kategorisi, benim etiketim ve uyarı kararım gönderilmez.
Çalışması için ön kayıt (data/ana_deney/on_kayit.md) ve uyarı kararlarım commit'lenmiş olmalıdır.
Her kayıtta model sürümü, tarih, ayarlar, istem ve ham yanıt durur.

Çıktı   : results/ana_deney/parti<N>/kosul_c_<model>.jsonl (ham yanıtlar) ve kosul_c_<model>.csv
Kullanım: python scripts/ana_6_kosul_c.py --parti 1 --model gemini
          python scripts/ana_6_kosul_c.py --parti 1 --model gpt-oss
"""
import argparse

import gemini
from ana_ortak import VERI, commit_sart, csv_oku, csv_yaz, goster, sonuc_klasoru, veri_klasoru
from kosul_c_deneme import MODELLER, SEMA_IKI_MODEL, dogrula, ozetle


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--parti", type=int, required=True)
    p.add_argument("--model", choices=list(MODELLER), required=True)
    a = p.parse_args()
    klasor, cikti, istemci = veri_klasoru(a.parti), sonuc_klasoru(a.parti), MODELLER[a.model]
    if not (cikti / "uyarilar.csv").exists():
        raise SystemExit(f"Önce: python scripts/ana_3_tara.py --parti {a.parti}")
    commit_sart(VERI / "on_kayit.md", "Ölçütler veri toplanmadan önce commit'lenmeli.")
    commit_sart(klasor / "uyari_kararlari.csv", "Uyarı kararlarınız modelin yanıtından önce commit'lenmeli.")
    kayitlar = dogrula(csv_oku(cikti / "uyarilar.csv"), klasor / "kodlar", cikti / f"kosul_c_{a.model}.jsonl",
                       istemci, SEMA_IKI_MODEL, bicim_deneme=3)
    ozet = ozetle(kayitlar, lambda k: {"uyari_no": k["uyari_no"], "deneme": 1 + len(k.get("bozuk_yanitlar", []))}, istemci)
    csv_yaz(cikti / f"kosul_c_{a.model}.csv", ozet)
    gemini.ozet_yazdir(ozet)
    print(f"Yazıldı: {goster(cikti / f'kosul_c_{a.model}.csv')}")


if __name__ == "__main__":
    main()
