"""Gemini API çağrıları için ortak bölüm: model, fiyat, anahtar, çağrı ve token hesabı.

Koşul C denemesi ve ana deney betikleri bunu kullanır; model yalnız burada değişir.

Neden gemini-3.6-flash: Google, gemini-3.5-flash'ı 8 Ekim 2026'da kullanımdan kaldırdı ve bu ada
gelen istekleri sessizce gemini-3.6-flash'a yönlendiriyor. Hangi modelin yanıt verdiği belli olsun
diye yeni ad açıkça yazılır ve her yanıttaki modelVersion alanı denetlenir.
Kaynak: https://ai.google.dev/gemini-api/docs/changelog (erişim: 26 Aralık 2026)

temperature gönderilmez: 3.6'dan itibaren API bu parametreyi yok sayıyor. Bu yüzden aynı istem
yeniden çalıştırıldığında yanıt birebir aynı çıkmayabilir; ham yanıtların tamamı saklanır.
"""
import getpass
import json
import os
import time
import urllib.error
import urllib.request
from datetime import date

MODEL = "gemini-3.6-flash"
DUSUNME = "medium"  # modelin varsayılanı; varsayılan ileride değişirse diye açıkça yazılır
URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


class GeminiHatasi(Exception):
    """Betiğin düzgün bir mesajla durmasını sağlayan hata."""


Hata = GeminiHatasi


def ayarlar():
    return {"saglayici": "Google", "thinkingLevel": DUSUNME}


def fiyat(gun):
    """(girdi, çıktı) fiyatı, ABD doları / 1 milyon token, ücretli standart katman.

    Kaynak: https://ai.google.dev/gemini-api/docs/pricing (erişim: 26 Aralık 2026).
    Ücretsiz katmanda ödeme yoktur; bu değerler "ücretli olsaydı" maliyetini hesaplar.
    """
    return (0.75, 3.75) if gun < date(2027, 1, 1) else (1.50, 7.50)


def anahtar_al():
    """Anahtarı ortam değişkeninden okur, yoksa ekranda göstermeden sorar. Dosyaya yazmaz."""
    anahtar = os.environ.get("GEMINI_API_KEY", "").strip()
    if not anahtar:
        anahtar = getpass.getpass("Gemini API anahtarı (yazarken görünmez): ").strip()
    if not anahtar:
        raise SystemExit("Anahtar girilmedi.")
    return anahtar


def cagir(istem, anahtar, sema=None, deneme=5):
    """Tek bir istem gönderir; (yanıt, süre_sn) döndürür. Geçici hatalarda bekleyip yeniden dener."""
    ayar = {"thinkingConfig": {"thinkingLevel": DUSUNME}}
    if sema:
        ayar.update(responseMimeType="application/json", responseSchema=sema)
    govde = json.dumps({"contents": [{"role": "user", "parts": [{"text": istem}]}],
                        "generationConfig": ayar}).encode("utf-8")
    for i in range(deneme):
        istek = urllib.request.Request(URL.format(model=MODEL), data=govde, headers={
            "Content-Type": "application/json", "x-goog-api-key": anahtar})
        basla = time.perf_counter()
        try:
            with urllib.request.urlopen(istek, timeout=180) as r:
                yanit = json.loads(r.read().decode("utf-8"))
            sure = time.perf_counter() - basla
            surum = yanit.get("modelVersion", "")
            if surum and not surum.startswith(MODEL):
                raise GeminiHatasi(f"İstenen model {MODEL}, yanıt veren model {surum}. Durduruldu.")
            return yanit, sure
        except urllib.error.HTTPError as hata:
            ayrinti = hata.read().decode("utf-8", "replace")
            if hata.code == 429 and "PerDay" in ayrinti:
                raise GeminiHatasi("Ücretsiz günlük kota doldu. Yarın aynı komutu yeniden çalıştırın; "
                                   "kaldığı yerden sürer.") from None
            if hata.code not in (429, 500, 502, 503, 504) or i == deneme - 1:
                raise GeminiHatasi(f"API hatası {hata.code}: {ayrinti[:400]}") from None
            neden = f"API {hata.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as hata:
            if i == deneme - 1:
                raise GeminiHatasi(f"Bağlantı kurulamadı: {hata}") from None
            neden = "Bağlantı sorunu"
        bekle = 15 * (i + 1)
        print(f"  {neden}, {bekle} sn bekleniyor...")
        time.sleep(bekle)


def metin(yanit):
    """Yanıttaki metni döndürür (düşünme bölümleri hariç); metin yoksa boş dize."""
    try:
        parcalar = yanit["candidates"][0]["content"]["parts"]
    except (KeyError, IndexError):
        return ""
    return "".join(p.get("text", "") for p in parcalar if not p.get("thought"))


def kullanim(yanit, gun):
    """Token sayılarını ve ücretli katman fiyatıyla maliyeti döndürür."""
    k = yanit.get("usageMetadata", {})
    girdi, cikti = k.get("promptTokenCount", 0), k.get("candidatesTokenCount", 0)
    dusunme = k.get("thoughtsTokenCount", 0)  # çıktı fiyatıyla ücretlendirilir
    f_girdi, f_cikti = fiyat(gun)
    return {"girdi_token": girdi, "cikti_token": cikti, "dusunme_token": dusunme,
            "maliyet_usd": round((girdi * f_girdi + (cikti + dusunme) * f_cikti) / 1_000_000, 6)}


def surum(yanit):
    """Yanıtı veren model sürümü."""
    return yanit.get("modelVersion", MODEL)


def jsonl_oku(yol):
    if not yol.exists():
        return []
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def jsonl_ekle(yol, kayit):
    """Her yanıt alındığı anda yazılır; betik yarıda kalırsa alınan yanıtlar kaybolmaz."""
    yol.parent.mkdir(parents=True, exist_ok=True)
    with yol.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(kayit, ensure_ascii=False) + "\n")


def ozet_yazdir(satirlar):
    """Çağrı sayısı, ortalama token, süre ve toplam maliyet."""
    n = len(satirlar)
    if not n:
        return
    ort = lambda alan: sum(float(r[alan]) for r in satirlar) / n
    toplam = sum(float(r["maliyet_usd"]) for r in satirlar)
    print(f"\nÇağrı: {n} | ortalama girdi {ort('girdi_token'):.0f}, çıktı {ort('cikti_token'):.0f}, "
          f"düşünme {ort('dusunme_token'):.0f} token | ortalama süre {ort('sure_sn'):.1f} sn")
    print(f"Ücretli katman fiyatıyla toplam {toplam:.4f} $, çağrı başına {toplam / n:.5f} $")
