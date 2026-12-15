"""Koşul C denemesi: Bandit ve Semgrep uyarılarını Gemini'ye doğrulatır (5 örnek).

Amaç, ana deneyden önce yanıt biçimini, token sayısını, süreyi ve maliyeti ölçmektir.
Her uyarı için ayrı bir çağrı yapılır. Modele örneğin adı, veri kümesindeki CWE'si ve
referans etiketi GÖNDERİLMEZ; yalnız kod ve uyarı gönderilir.

Girdi : results/raw/bandit.json, results/raw/semgrep.json, samples/, data/manual_labels.csv
Çıktı : results/kosul_c_deneme/
    yanitlar.jsonl  her çağrının istemi, ham yanıtı, süresi ve token kaydı
    ozet.csv        uyarı başına karar, token, süre ve maliyet

Kullanım:
    python scripts/kosul_c_deneme.py --kuru   # çağrı yapmadan istemleri gösterir (anahtar gerekmez)
    python scripts/kosul_c_deneme.py          # gerçek çağrı; GEMINI_API_KEY ortam değişkeni gerekir
"""
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results" / "kosul_c_deneme"

MODEL = "gemini-3.5-flash"
URL = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"
# ABD doları / 1 milyon token. Deney günü fiyat sayfasından yeniden kontrol edin:
# https://ai.google.dev/gemini-api/docs/pricing  (erişim: 5 Aralık 2026)
FIYAT_GIRDI, FIYAT_CIKTI = 1.50, 9.00

# Farklı durumları kapsayan 5 örnek: 3 "var", 1 "yok" (Bandit'in tek yanlış pozitifi), 1 "belirsiz".
ORNEKLER = [
    "CWE-078_codeql_1",
    "CWE-089_author_1",
    "CWE-918_codeql_1",
    "CWE-502_author_1",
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


def istem_olustur(uyari):
    kod = (ROOT / "samples" / f"{uyari['sample_id']}.py").read_text(encoding="utf-8")
    numarali = "\n".join(f"{i}: {satir}" for i, satir in enumerate(kod.splitlines(), 1))
    return ISTEM.format(kod=numarali, **{k: v for k, v in uyari.items() if k != "sample_id"})


def cagir(istem, anahtar, deneme=4):
    """Gemini'yi çağırır; (yanıt, süre) döndürür. 429/5xx hatalarında bekleyip yeniden dener."""
    govde = json.dumps({
        "contents": [{"role": "user", "parts": [{"text": istem}]}],
        "generationConfig": {"temperature": 0, "responseMimeType": "application/json",
                             "responseSchema": SEMA},
    }).encode("utf-8")
    for i in range(deneme):
        istek = urllib.request.Request(URL, data=govde, headers={
            "Content-Type": "application/json", "x-goog-api-key": anahtar})
        basla = time.perf_counter()
        try:
            with urllib.request.urlopen(istek, timeout=120) as r:
                return json.loads(r.read().decode("utf-8")), time.perf_counter() - basla
        except urllib.error.HTTPError as hata:
            if hata.code not in (429, 500, 502, 503, 504) or i == deneme - 1:
                raise SystemExit(f"API hatası {hata.code}: {hata.read().decode('utf-8', 'replace')[:500]}")
            bekle = 15 * (i + 1)
            print(f"  API {hata.code} döndürdü, {bekle} sn bekleniyor...")
            time.sleep(bekle)


def karar_oku(yanit):
    """Modelin JSON yanıtını okur; biçim bozuksa kararı 'biçim hatası' yazar."""
    try:
        parcalar = yanit["candidates"][0]["content"]["parts"]
        return json.loads("".join(p.get("text", "") for p in parcalar if not p.get("thought")))
    except (KeyError, IndexError, json.JSONDecodeError):
        return {"karar": "biçim hatası"}


def main():
    uyarilar = uyarilari_oku()
    if "--kuru" in sys.argv:
        for i, u in enumerate(uyarilar, 1):
            print(f"===== {i}/{len(uyarilar)}  {u['sample_id']}  {u['arac']} =====")
            print(istem_olustur(u))
        print(f"Toplam {len(uyarilar)} uyarı, {len(ORNEKLER)} örnek. Çağrı yapılmadı.")
        return

    anahtar = os.environ.get("GEMINI_API_KEY", "").strip()
    if not anahtar:
        raise SystemExit("GEMINI_API_KEY ortam değişkeni tanımlı değil. Önce --kuru ile deneyebilirsiniz.")

    with (ROOT / "data" / "manual_labels.csv").open(newline="", encoding="utf-8-sig") as f:
        etiketler = {r["sample_id"]: r["acik"] for r in csv.DictReader(f)}

    kayitlar, ozet = [], []
    for i, u in enumerate(uyarilar, 1):
        istem = istem_olustur(u)
        tarih = datetime.now().astimezone().isoformat(timespec="seconds")
        yanit, sure = cagir(istem, anahtar)
        karar = karar_oku(yanit)
        k = yanit.get("usageMetadata", {})
        girdi = k.get("promptTokenCount", 0)
        # Düşünme tokenları çıktı fiyatıyla ücretlendirilir.
        dusunme = k.get("thoughtsTokenCount", 0)
        cikti = k.get("candidatesTokenCount", 0)
        maliyet = (girdi * FIYAT_GIRDI + (cikti + dusunme) * FIYAT_CIKTI) / 1_000_000
        kayitlar.append({"tarih": tarih, "model": yanit.get("modelVersion", MODEL), **u,
                         "istem": istem, "sure_sn": round(sure, 2), "yanit": yanit})
        ozet.append({"sample_id": u["sample_id"], "ornek_etiketi": etiketler[u["sample_id"]],
                     "arac": u["arac"], "kural": u["kural"], "satir": u["satir"],
                     "llm_karar": karar.get("karar", ""), "llm_cwe": karar.get("cwe", ""),
                     "girdi_token": girdi, "cikti_token": cikti, "dusunme_token": dusunme,
                     "sure_sn": round(sure, 2), "maliyet_usd": round(maliyet, 6),
                     "gerekce": karar.get("gerekce", "")})
        print(f"{i}/{len(uyarilar)} {u['sample_id']:18} {u['arac']:8} -> {karar.get('karar')}  "
              f"({girdi}+{cikti}+{dusunme} token, {sure:.1f} sn)")

    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "yanitlar.jsonl").open("w", encoding="utf-8") as f:
        for kayit in kayitlar:
            f.write(json.dumps(kayit, ensure_ascii=False) + "\n")
    with (OUT / "ozet.csv").open("w", newline="", encoding="utf-8") as f:
        yazici = csv.DictWriter(f, fieldnames=list(ozet[0]))
        yazici.writeheader()
        yazici.writerows(ozet)

    n = len(ozet)
    toplam = sum(r["maliyet_usd"] for r in ozet)
    print(f"\nÇağrı: {n} | ortalama girdi {sum(r['girdi_token'] for r in ozet) / n:.0f}, "
          f"çıktı+düşünme {sum(r['cikti_token'] + r['dusunme_token'] for r in ozet) / n:.0f} token | "
          f"ortalama süre {sum(r['sure_sn'] for r in ozet) / n:.1f} sn")
    print(f"Ücretli katman fiyatıyla toplam {toplam:.4f} $, çağrı başına {toplam / n:.5f} $")
    print(f"Yazıldı: {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
