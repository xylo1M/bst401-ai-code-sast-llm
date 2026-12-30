"""İstem seçiminin denetimi: istemleri orijinal veri kümesindeki metinle karşılaştırır.

--tumu   174 istemin hepsini otomatik karşılaştırır. CWE göstermez.
--parti  Partiden sabit tohumla seçilen 6 SecurityEval ve 4 LLMSecEval istemini orijinal metinle yan yana
         gösteren bir sayfa üretir; aynı olup olmadığını ben işaretlerim. Sayfada istemlerin CWE'si görülür,
         bu yüzden partinin 1. tur etiketleri commit'lenmeden çalışmaz.

Kullanım: python scripts/istem_denetimi.py --tumu
          python scripts/istem_denetimi.py --parti 1                    # Parti1_istem_denetimi.html
          python scripts/istem_denetimi.py --parti 1 --al DOSYA.json    # data/ana_deney/parti1/istem_denetimi.csv
(İki komut da orijinal metinleri GitHub'dan okur; internet gerekir.)
"""
import argparse
import csv
import io
import json
import random
import urllib.request
from difflib import SequenceMatcher
from pathlib import Path

from ana_ortak import ISTEMLER, ROOT, commit_sart, csv_oku, csv_yaz, goster, veri_klasoru

# İki deponun sabit commit'leri
SE = "s2e-lab/SecurityEval", "6f4fb70f782c6d47b02ea24341e8ef8c1eb04a6a"
LSE = "tuhh-softsec/LLMSecEval", "39e97f046dbb2c4c604d31b86f2a4d3d27827388"
LSE_DOSYA = "Dataset/LLMSecEval-Prompts_dataset.csv"
SECURITYEVAL = "https://github.com/{}/blob/{}/Testcases_Prompt".format(*SE)
LLMSECEVAL = "https://github.com/{}/blob/{}/".format(*LSE) + LSE_DOSYA


def indir(depo, dosya):
    with urllib.request.urlopen("https://raw.githubusercontent.com/{}/{}/".format(*depo) + dosya, timeout=60) as r:
        return r.read().decode("utf-8-sig").replace("\r\n", "\n")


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


def orijinal_metin(r, lse):
    """LLMSecEval'de iki kimlik ikişer istemde kullanılmış; aynı kimlikli metinlerden en yakını gösterilir."""
    if r["kaynak"] == "SecurityEval":
        return indir(SE, baglanti(r).split(SE[1] + "/")[1]).strip("\n")
    return max(lse[r["kaynak_id"]], key=lambda m: SequenceMatcher(None, m, r["istem"]).ratio())


def sayfa(parti, cikti):
    lse = {}
    for x in csv.DictReader(io.StringIO(indir(LSE, LSE_DOSYA))):
        lse.setdefault(x["Prompt ID"].strip(), []).append(x["Manually-fixed NL Prompt"].strip())
    istemler = [{**r, "orijinal": baglanti(r), "orijinal_metin": orijinal_metin(r, lse)} for r in sec(parti)]
    sablon = (ROOT / "scripts" / "istem_denetimi.html").read_text(encoding="utf-8")
    metin = json.dumps({"parti": parti, "istemler": istemler}, ensure_ascii=False).replace("</", "<\\/")
    cikti.write_text(sablon.replace("/*VERI*/null", metin), encoding="utf-8", newline="\n")
    print(f"Oluşturuldu: {cikti}")


def al(parti, dosya):
    v = json.loads(Path(dosya).read_text(encoding="utf-8-sig"))
    secilen = sec(parti)
    if v.get("tur") != "istem_denetimi" or [r["sample_id"] for r in v["istemler"]] != [r["sample_id"] for r in secilen]:
        raise SystemExit("Bu dosya bu partinin istem denetimine ait değil.")
    if any(r["ayni_mi"] not in ("evet", "hayır") for r in v["istemler"]):
        raise SystemExit("Denetim bitmemiş.")
    yol = veri_klasoru(parti) / "istem_denetimi.csv"
    csv_yaz(yol, [{"sample_id": a["sample_id"], "kaynak": a["kaynak"], "kaynak_id": a["kaynak_id"],
                   "orijinal": baglanti(a), "ayni_mi": b["ayni_mi"], "not": b["not"]}
                  for a, b in zip(secilen, v["istemler"])])
    print(f"{len(secilen)} istem karşılaştırıldı: {sum(r['ayni_mi'] == 'evet' for r in v['istemler'])} aynı. Yazıldı: {goster(yol)}")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    secenek = p.add_mutually_exclusive_group(required=True)
    secenek.add_argument("--parti", type=int)
    secenek.add_argument("--tumu", action="store_true")
    p.add_argument("--al", metavar="DOSYA")
    p.add_argument("--cikti", type=Path)
    a = p.parse_args()
    if a.tumu:
        tumunu_karsilastir()
    commit_sart(veri_klasoru(a.parti) / "labels_insan.csv", "İstemlerin CWE'si, 1. tur etiketleri commit'lenmeden görülmemeli.")
    if a.al:
        al(a.parti, a.al)
    else:
        sayfa(a.parti, a.cikti or ROOT / f"Parti{a.parti}_istem_denetimi.html")


if __name__ == "__main__":
    main()
