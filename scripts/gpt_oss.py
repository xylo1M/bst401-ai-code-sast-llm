"""İkinci doğrulayıcı model: openai/gpt-oss-120b (Groq üzerinden). gemini.py ile aynı işlevleri sunar.

Neden bu model: Kodları Gemini üretti, 2. tur etiketleri Claude'dan geliyor. gpt-oss-120b'nin geliştiricisi
(OpenAI) ikisinden de farklıdır. Ağırlıkları açıktır; aynı sürüm ileride başka bir yerde de çalıştırılabilir.
Groq'un ücretsiz katmanında kart istemeden kullanılabilir ve yanıtı JSON şemasına zorlayabilir.

Kaynaklar (erişim: 30 Aralık 2026):
    model, fiyat   https://console.groq.com/docs/model/openai/gpt-oss-120b , https://console.groq.com/docs/models
    sınırlar       https://console.groq.com/docs/rate-limits
    yanıt biçimi   https://console.groq.com/docs/structured-outputs
    düşünme        https://console.groq.com/docs/reasoning
"""
import getpass
import json
import os
import re
import time
import urllib.error
import urllib.request

MODEL = "openai/gpt-oss-120b"
URL = "https://api.groq.com/openai/v1/chat/completions"
# Varsayılanlar ileride değişirse sonuç etkilenmesin diye hepsi açıkça yazılır.
# max_completion_tokens: varsayılanı 1024'tür ve düşünme tokenları da buna girer; yanıt yarıda kesilmesin.
AYAR = {"reasoning_effort": "medium", "temperature": 0.6, "top_p": 0.95, "seed": 2026, "max_completion_tokens": 4096}
UZUN_BEKLEME = 300  # sn; API bundan uzun beklememizi isterse günlük sınır dolmuş sayılır


class GroqHatasi(Exception):
    """Betiğin düzgün bir mesajla durmasını sağlayan hata."""


Hata = GroqHatasi


def ayarlar():
    return {"saglayici": "Groq", **AYAR}


def fiyat(gun):
    """(girdi, çıktı) fiyatı, ABD doları / 1 milyon token. Ücretsiz katmanda ödeme yoktur."""
    return 0.33, 0.71


def anahtar_al():
    """Anahtarı ortam değişkeninden okur, yoksa ekranda göstermeden sorar. Dosyaya yazmaz."""
    anahtar = os.environ.get("GROQ_API_KEY", "").strip()
    if not anahtar:
        anahtar = getpass.getpass("Groq API anahtarı (yazarken görünmez): ").strip()
    if not anahtar:
        raise SystemExit("Anahtar girilmedi.")
    return anahtar


def json_sema(sema):
    """Gemini biçimindeki şemayı ('OBJECT', 'STRING') standart JSON Schema'ya çevirir. Alanlar aynı kalır."""
    ozellik = {k: {**v, "type": v["type"].lower()} for k, v in sema["properties"].items()}
    return {"type": "object", "properties": ozellik, "required": list(ozellik), "additionalProperties": False}


def bekleme_suresi(hata, i):
    """API'nin istediği bekleme (retry-after); vermediyse artan süre."""
    try:
        return float(hata.headers.get("retry-after", "")) + 1
    except ValueError:
        return 15 * (i + 1)


def cagir(istem, anahtar, sema=None, deneme=6):
    """Tek bir istem gönderir; (yanıt, süre_sn) döndürür. Geçici hatalarda bekleyip yeniden dener."""
    govde = {"model": MODEL, "messages": [{"role": "user", "content": istem}], **AYAR}
    if sema:
        govde["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "uyari_karari", "strict": True, "schema": json_sema(sema)}}
    veri = json.dumps(govde).encode("utf-8")
    for i in range(deneme):
        istek = urllib.request.Request(URL, data=veri, headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {anahtar}",
            "User-Agent": "bst401-kosul-c/1.0"})  # Groq, adı belirtilmeyen istemcileri reddediyor
        basla = time.perf_counter()
        try:
            with urllib.request.urlopen(istek, timeout=180) as r:
                yanit = json.loads(r.read().decode("utf-8"))
            sure = time.perf_counter() - basla
            if yanit.get("model") != MODEL:
                raise GroqHatasi(f"İstenen model {MODEL}, yanıt veren model {yanit.get('model')}. Durduruldu.")
            return yanit, sure
        except urllib.error.HTTPError as hata:
            sure = time.perf_counter() - basla
            ayrinti = hata.read().decode("utf-8", "replace")
            if hata.code == 400 and "json_validate_failed" in ayrinti:
                # Model yanıt verdi ama şemaya uymadı: bağlantı hatası değil, biçim hatasıdır.
                return {"model": MODEL, "bicim_hatasi": json.loads(ayrinti)}, sure
            bekle = bekleme_suresi(hata, i)
            if hata.code == 429 and (bekle > UZUN_BEKLEME or re.search(r"per day|\b[RT]PD\b", ayrinti)):
                raise GroqHatasi("Groq'un ücretsiz günlük sınırı doldu. Yarın aynı komutu yeniden çalıştırın; "
                                 "kaldığı yerden sürer.") from None
            if hata.code not in (429, 498, 500, 502, 503, 504) or i == deneme - 1:
                raise GroqHatasi(f"API hatası {hata.code}: {ayrinti[:400]}") from None
            neden = f"API {hata.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as hata:
            if i == deneme - 1:
                raise GroqHatasi(f"Bağlantı kurulamadı: {hata}") from None
            neden, bekle = "Bağlantı sorunu", 15 * (i + 1)
        print(f"  {neden}, {bekle:.0f} sn bekleniyor...")
        time.sleep(bekle)


def metin(yanit):
    """Yanıttaki metni döndürür (düşünme bölümü ayrı alandadır, buraya girmez)."""
    try:
        return yanit["choices"][0]["message"].get("content") or ""
    except (KeyError, IndexError):
        return ""


def kullanim(yanit, gun):
    """Token sayılarını ve ücretli katman fiyatıyla maliyeti döndürür."""
    k = yanit.get("usage") or {}
    girdi, hepsi = k.get("prompt_tokens", 0), k.get("completion_tokens", 0)
    dusunme = (k.get("completion_tokens_details") or {}).get("reasoning_tokens", 0)  # completion_tokens'ın içindedir
    f_girdi, f_cikti = fiyat(gun)
    return {"girdi_token": girdi, "cikti_token": hepsi - dusunme, "dusunme_token": dusunme,
            "maliyet_usd": round((girdi * f_girdi + hepsi * f_cikti) / 1_000_000, 6)}


def surum(yanit):
    """Yanıtı veren model ve sağlayıcının sürüm izi."""
    return " ".join(x for x in (yanit.get("model", MODEL), yanit.get("system_fingerprint")) if x)
