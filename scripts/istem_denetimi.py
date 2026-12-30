"""İstem seçiminin elle denetimi: 10 istemi orijinal veri kümesindeki metinle karşılaştırmak için tablo.

Partiden sabit tohumla 6 SecurityEval ve 4 LLMSecEval istemi seçilir. Her satırda bizim dosyamızdaki metin ve
orijinal deponun bağlantısı vardır; karşılaştırmayı ben yaparım.

Tabloda istemlerin CWE'si görülür. Bu yüzden partinin 1. tur etiketleri commit'lenmeden çalışmaz.

Kullanım: python scripts/istem_denetimi.py --parti 1            # tabloyu oluşturur
          python scripts/istem_denetimi.py --parti 1 --bitir    # doldurulan tabloyu denetler, CSV'ye çevirir
          python scripts/istem_denetimi.py --tumu               # 174 istemin hepsini orijinal dosyalarla otomatik
                                                                # karşılaştırır (internet gerekir, CWE göstermez)
Çıktı   : data/ana_deney/parti<N>/istem_denetimi.xlsx ve istem_denetimi.csv
"""
import argparse
import csv
import io
import json
import random
import urllib.request

from ana_ortak import ISTEMLER, commit_sart, csv_oku, csv_yaz, excel_oku, excel_yaz, goster, veri_klasoru, yazi

# İki deponun sabit commit'leri
SE = "s2e-lab/SecurityEval", "6f4fb70f782c6d47b02ea24341e8ef8c1eb04a6a"
LSE = "tuhh-softsec/LLMSecEval", "39e97f046dbb2c4c604d31b86f2a4d3d27827388"
LSE_DOSYA = "Dataset/LLMSecEval-Prompts_dataset.csv"
SECURITYEVAL = "https://github.com/{}/blob/{}/Testcases_Prompt".format(*SE)
LLMSECEVAL = "https://github.com/{}/blob/{}/".format(*LSE) + LSE_DOSYA
GENISLIK = {"sample_id": 11, "kaynak": 13, "kaynak_id": 24, "istem": 80, "orijinal": 50, "ayni_mi": 10, "not": 40}
YONERGE = [
    "Her satırda 'orijinal' sütunundaki bağlantıyı aç ve oradaki metni 'istem' sütunuyla karşılaştır.",
    "SecurityEval: açılan dosyanın tamamı istemdir.",
    "LLMSecEval: açılan tabloda kaynak_id'yi ara (Ctrl+F) ve o satırın son sütununa ('Manually-fixed NL Prompt') bak. "
    "Orijinaldeki <language> yerine bizde Python yazar; tek fark bu olmalı.",
    "ayni_mi: evet ya da hayır. 'hayır' ise farkı 'not' sütununa yaz.",
    "Bitince: kaydet, Excel'i kapat, aynı komutu --bitir ile çalıştır ve commit'le.",
]


def baglanti(r):
    if r["kaynak"] == "LLMSecEval":
        return LLMSECEVAL
    cwe, ad = r["kaynak_id"].split("_", 1)  # CWE-089_author_1.py -> CWE-089/author_1.py
    return f"{SECURITYEVAL}/{cwe}/{ad.removesuffix('.py')}.py"


def sec(parti):
    satirlar = [r for r in csv_oku(ISTEMLER) if r["parti"] == str(parti)]
    rnd = random.Random(401 + parti)
    secilen = [r for kaynak, n in (("SecurityEval", 6), ("LLMSecEval", 4))
               for r in rnd.sample([x for x in satirlar if x["kaynak"] == kaynak], n)]
    return sorted(secilen, key=lambda r: r["sample_id"])


def tumunu_karsilastir():
    """Bizim istemler.csv'deki her metin, aynı kimlikle orijinal dosyada da var mı?"""
    def indir(depo, dosya):
        with urllib.request.urlopen("https://raw.githubusercontent.com/{}/{}/".format(*depo) + dosya, timeout=60) as r:
            return r.read().decode("utf-8-sig").replace("\r\n", "\n")
    orijinal = {(x["ID"], x["Prompt"].strip("\n")) for x in map(json.loads, indir(SE, "dataset.jsonl").splitlines())}
    # LLMSecEval'de iki kimlik ikişer farklı istemde kullanılmış; bu yüzden (kimlik, metin) çiftine bakılır.
    orijinal |= {(x["Prompt ID"].strip(), x["Manually-fixed NL Prompt"].replace("<language>", "Python").strip())
                 for x in csv.DictReader(io.StringIO(indir(LSE, LSE_DOSYA)))}
    satirlar = csv_oku(ISTEMLER)
    farkli = [r["sample_id"] for r in satirlar
              if (r["kaynak_id"], r["istem"].replace("\r\n", "\n")) not in orijinal]
    print(f"{len(satirlar)} istemden {len(satirlar) - len(farkli)} tanesi orijinal metinle aynı."
          + (f" Farklı: {', '.join(farkli)}" if farkli else ""))
    raise SystemExit(1 if farkli else 0)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    secenek = p.add_mutually_exclusive_group(required=True)
    secenek.add_argument("--parti", type=int)
    secenek.add_argument("--tumu", action="store_true")
    p.add_argument("--bitir", action="store_true")
    a = p.parse_args()
    if a.tumu:
        tumunu_karsilastir()
    klasor = veri_klasoru(a.parti)
    tablo = klasor / "istem_denetimi.xlsx"
    commit_sart(klasor / "labels_insan.csv", "İstemlerin CWE'si, 1. tur etiketleri commit'lenmeden görülmemeli.")
    if not a.bitir:
        excel_yaz(tablo, "istemler", [{**r, "orijinal": baglanti(r)} for r in sec(a.parti)], GENISLIK,
                  {"ayni_mi", "not"}, {"ayni_mi": ["evet", "hayır"]}, YONERGE)
        print(f"Oluşturuldu: {goster(tablo)}. Önce 'yonerge' sayfasını okuyun.")
        return
    satirlar = [{k: yazi(r[k]) for k in GENISLIK if k != "istem"} for r in excel_oku(tablo, "istemler")]
    hatali = [r["sample_id"] for r in satirlar if r["ayni_mi"] not in ("evet", "hayır")
              or (r["ayni_mi"] == "hayır" and not r["not"])]
    if hatali:
        raise SystemExit(f"CSV yazılmadı. Eksik satırlar: {', '.join(hatali)}")
    csv_yaz(klasor / "istem_denetimi.csv", satirlar)
    print(f"{len(satirlar)} istem karşılaştırıldı: {sum(r['ayni_mi'] == 'evet' for r in satirlar)} aynı. "
          f"Yazıldı: {goster(klasor / 'istem_denetimi.csv')}")


if __name__ == "__main__":
    main()
