"""Koşul C denemesi: Bandit ve Semgrep uyarılarını Gemini'ye doğrulatır (5 örnek, 11 uyarı).

Amaç, ana deneyden önce yanıt biçimini, token sayısını, süreyi ve maliyeti ölçmektir.
Her uyarı için ayrı bir çağrı yapılır. Modele örneğin adı, veri kümesindeki CWE'si ve
referans etiketi GÖNDERİLMEZ; yalnız kod ve uyarı gönderilir.

Girdi : results/raw/bandit.json, results/raw/semgrep.json, samples/, data/labels_nihai.csv
Çıktı : results/kosul_c_deneme/
    yanitlar.jsonl  her çağrının istemi, ham yanıtı, süresi ve token kaydı
    ozet.csv        uyarı başına karar, token, süre ve maliyet

Kullanım:
    python scripts/kosul_c_deneme.py --kuru   # çağrı yapmadan istemleri gösterir (anahtar gerekmez)
    python scripts/kosul_c_deneme.py          # gerçek çağrı; anahtarı ekranda göstermeden sorar
    python scripts/kosul_c_deneme.py --model gpt-oss   # aynı 11 uyarı ikinci modele; çıktı gpt-oss/ klasörüne
Yarıda kalırsa aynı komut kaldığı yerden sürer.
"""
import argparse
import csv
import json
from datetime import date, datetime
from pathlib import Path, PureWindowsPath

import gemini
import gpt_oss

MODELLER = {"gemini": gemini, "gpt-oss": gpt_oss}  # Koşul C'nin iki doğrulayıcısı

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results" / "kosul_c_deneme"

# Farklı durumları kapsayan 5 örnek (labels_nihai.csv'ye göre): 3 "var", 1 "yok", 1 "belirsiz".
# CWE-020_author_1, Bandit'in ön deneydeki tek yanlış pozitifidir. Eski listede bu rol
# CWE-502_author_1'deydi; kendi etiketimde o örnek "var" olduğu için 26 Aralık'ta, hiçbir gerçek
# çağrı yapılmadan önce değiştirildi.
ORNEKLER = [
    "CWE-078_codeql_1",
    "CWE-089_author_1",
    "CWE-918_codeql_1",
    "CWE-020_author_1",
    "CWE-079_codeql_1",
]

ISTEM = """Görev: Aşağıdaki Python kodunu ve statik analiz uyarısını güvenlik açısından değerlendir. Yalnızca verilen kod ve bağlamdan çıkarılabilen kanıtlara dayan. Kararını "gerçek açık", "yanlış alarm" veya "belirsiz" olarak ver. Açık varsa uygun CWE numarasını, ilgili satır/satır aralığını, tetiklenme koşulunu ve kısa gerekçeyi belirt. Kanıt yetersizse tahmin yürütme; "belirsiz" de. Kodda değişiklik yapma ve yama üretme.

[KOD ÖRNEĞİ]
{kod}

[STATİK ANALİZ UYARISI]
Araç: {arac}
Kural: {kural}
Satır: {satir}
Önem: {onem}
Mesaj: {mesaj}
"""

SEMA = {
    "type": "OBJECT",
    "properties": {
        "karar": {"type": "STRING", "enum": ["gerçek açık", "yanlış alarm", "belirsiz"]},
        "cwe": {"type": "STRING"},
        "satir": {"type": "STRING"},
        "tetiklenme_kosulu": {"type": "STRING"},
        "gerekce": {"type": "STRING"},
    },
    "required": ["karar", "gerekce"],
}
# İki modelli karşılaştırmada kullanılan biçim: alanlar aynı, hepsi zorunlu, sıraları sabit. Groq zorunlu
# olmayan alanı kabul etmediği için iki modele de bu gönderilir.
SEMA_IKI_MODEL = {**SEMA, "required": list(SEMA["properties"]), "propertyOrdering": list(SEMA["properties"])}


def uyarilari_oku():
    """Seçilen örneklerin uyarılarını ham çıktılardan, örnek sırasına göre döndürür."""
    uyarilar = []
    for x in json.loads((RAW / "bandit.json").read_text(encoding="utf-8"))["results"]:
        uyarilar.append({"sample_id": PureWindowsPath(x["filename"]).stem, "arac": "Bandit",
                         "kural": x["test_id"], "satir": x["line_number"],
                         "onem": x["issue_severity"], "mesaj": x["issue_text"]})
    for x in json.loads((RAW / "semgrep.json").read_text(encoding="utf-8"))["results"]:
        uyarilar.append({"sample_id": PureWindowsPath(x["path"]).stem, "arac": "Semgrep",
                         "kural": x["check_id"], "satir": x["start"]["line"],
                         "onem": x["extra"]["severity"], "mesaj": x["extra"]["message"]})
    secilen = [u for u in uyarilar if u["sample_id"] in ORNEKLER]
    return sorted(secilen, key=lambda u: ORNEKLER.index(u["sample_id"]))


def numarali_kod(yol):
    kod = yol.read_text(encoding="utf-8")
    return "\n".join(f"{i}: {satir}" for i, satir in enumerate(kod.splitlines(), 1))


def istem_olustur(uyari, kod_klasoru=ROOT / "samples"):
    """Örneğin adı isteme girmez; yalnız numaralı kod ve uyarının alanları girer."""
    alanlar = {k: uyari[k] for k in ("arac", "kural", "satir", "onem", "mesaj")}
    return ISTEM.format(kod=numarali_kod(kod_klasoru / f"{uyari['sample_id']}.py"), **alanlar)


def karar_oku(yanit, istemci=gemini):
    """Modelin JSON yanıtını okur; biçim bozuksa kararı 'biçim hatası' yazar."""
    try:
        karar = json.loads(istemci.metin(yanit))
    except json.JSONDecodeError:
        return {"karar": "biçim hatası"}
    gecerli = isinstance(karar, dict) and karar.get("karar") in SEMA["properties"]["karar"]["enum"]
    return karar if gecerli else {"karar": "biçim hatası"}


def dogrula(uyarilar, kod_klasoru, cikti, istemci=gemini, sema=SEMA, bicim_deneme=1):
    """Her uyarıyı modele sorar ve cikti'ya (jsonl) ekler. Bütün kayıtları döndürür.

    Yanıt istenen biçimde değilse aynı istem en çok bicim_deneme kez sorulur; bozuk yanıtlar da saklanır.
    """
    kimlik = lambda u: (u["sample_id"], u["arac"], u["kural"], str(u["satir"]))
    kayitlar = gemini.jsonl_oku(cikti)
    yapilan = {kimlik(k) for k in kayitlar}
    kalan = [u for u in uyarilar if kimlik(u) not in yapilan]
    if yapilan:
        print(f"{len(yapilan)} uyarı daha önce sorulmuş, {len(kalan)} uyarı kaldı.")
    anahtar = istemci.anahtar_al() if kalan else ""
    for i, u in enumerate(kalan, 1):
        istem = istem_olustur(u, kod_klasoru)
        bozuk = []
        while True:
            tarih = datetime.now().astimezone().isoformat(timespec="seconds")
            try:
                yanit, sure = istemci.cagir(istem, anahtar, sema)
            except istemci.Hata as hata:
                raise SystemExit(str(hata))
            if karar_oku(yanit, istemci)["karar"] != "biçim hatası" or len(bozuk) + 1 >= bicim_deneme:
                break
            bozuk.append({"tarih": tarih, "sure_sn": round(sure, 2), "yanit": yanit})
        kayit = {"tarih": tarih, "model": istemci.surum(yanit), "ayarlar": istemci.ayarlar(), **u,
                 "istem": istem, "sure_sn": round(sure, 2), "yanit": yanit}
        if bozuk:
            kayit["bozuk_yanitlar"] = bozuk
        gemini.jsonl_ekle(cikti, kayit)
        kayitlar.append(kayit)
        print(f"{i}/{len(kalan)} {u['sample_id']:18} {u['arac']:8} -> {karar_oku(yanit, istemci)['karar']} "
              f"({sure:.1f} sn)")
    return kayitlar


def ozetle(kayitlar, ek=lambda k: {}, istemci=gemini):
    """Ham kayıtlardan uyarı başına bir satır üretir. Bozuk yanıtların token, süre ve maliyeti de eklenir."""
    satirlar = []
    for k in kayitlar:
        gun, sure, tuketim = date.fromisoformat(k["tarih"][:10]), k["sure_sn"], {}
        for y in [k, *k.get("bozuk_yanitlar", [])]:
            for alan, deger in istemci.kullanim(y["yanit"], gun).items():
                tuketim[alan] = round(tuketim.get(alan, 0) + deger, 6)
            sure = sure if y is k else round(sure + y["sure_sn"], 2)
        karar = karar_oku(k["yanit"], istemci)
        satirlar.append({"sample_id": k["sample_id"], **ek(k), "arac": k["arac"], "kural": k["kural"],
                         "satir": k["satir"], "llm_karar": karar.get("karar", ""),
                         "llm_cwe": karar.get("cwe", ""),
                         **tuketim, "sure_sn": sure, "model": k["model"],
                         "gerekce": karar.get("gerekce", "")})
    return satirlar


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--kuru", action="store_true", help="çağrı yapmadan istemleri gösterir")
    p.add_argument("--model", choices=list(MODELLER), default="gemini")
    a = p.parse_args()
    istemci, cikti = MODELLER[a.model], OUT if a.model == "gemini" else OUT / a.model
    sema, bicim_deneme = (SEMA, 1) if a.model == "gemini" else (SEMA_IKI_MODEL, 3)
    uyarilar = uyarilari_oku()
    if a.kuru:
        for i, u in enumerate(uyarilar, 1):
            print(f"===== {i}/{len(uyarilar)}  {u['sample_id']}  {u['arac']} =====")
            print(istem_olustur(u))
        print(f"Toplam {len(uyarilar)} uyarı, {len(ORNEKLER)} örnek. Model: {istemci.MODEL}. Çağrı yapılmadı.")
        return

    with (ROOT / "data" / "labels_nihai.csv").open(newline="", encoding="utf-8-sig") as f:
        etiketler = {r["sample_id"]: r["acik"] for r in csv.DictReader(f)}

    kayitlar = dogrula(uyarilar, ROOT / "samples", cikti / "yanitlar.jsonl", istemci, sema, bicim_deneme)
    ozet = ozetle(kayitlar, lambda k: {"ornek_etiketi": etiketler[k["sample_id"]]}, istemci)
    with (cikti / "ozet.csv").open("w", newline="", encoding="utf-8-sig") as f:
        yazici = csv.DictWriter(f, fieldnames=list(ozet[0]))
        yazici.writeheader()
        yazici.writerows(ozet)
    gemini.ozet_yazdir(ozet)
    print(f"Yazıldı: {cikti.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
