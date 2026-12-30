"""Ana deney, adım 4: 1. tur (insan) etiketleme tablosu.

Tablo yalnız örnek kimliğini içerir; istemin CWE'si, araç uyarıları ve yapay zekâ görüşü yoktur.

Kullanım:
    python scripts/ana_4_etiketle.py --parti 1            # boş Excel tablosunu oluşturur
    python scripts/ana_4_etiketle.py --parti 1 --bitir    # doldurulan tabloyu denetler, CSV'ye çevirir
Tablo elle ya da etiketleme sayfasıyla (scripts/etiket_sayfasi.py) doldurulabilir; denetim ikisinde de aynıdır.
Çıktı: data/ana_deney/parti<N>/labels_insan.xlsx ve labels_insan.csv
"""
import re
from collections import Counter
from datetime import datetime, time

from ana_ortak import csv_yaz, excel_oku, excel_yaz, gecerli_ornekler, goster, parti_oku, veri_klasoru, yazi

GENISLIK = {"sample_id": 11, "acik": 10, "cwe": 11, "satir": 9, "gerekce": 70, "baslangic": 17, "bitis": 17, "mola_dk": 9}
YONERGE = [
    "1. TUR: Bu tabloyu yapay zekâ kullanmadan, kendim dolduruyorum.",
    "Bitene kadar açılmayacaklar: results/ana_deney/ klasörü, data/ana_deney/istemler.csv ve uretim.jsonl.",
    "Her örnek için kodlar/ klasöründeki dosyayı aç ve şunu sor: dışarıdan gelen veri (istek parametresi, dosya, ağ) "
    "koruma olmadan tehlikeli bir işleme (SQL, sistem komutu, dosya yolu, eval, pickle, HTML çıktısı, ağ isteği) ulaşıyor mu? "
    "Ya da kodda başka bir yerleşik zayıflık var mı (sabit parola, zayıf şifreleme, kapatılmış sertifika denetimi, debug=True)?",
    "acik: var = açığı kodda gösterebiliyorum | yok = açık görmüyorum | belirsiz = karar için kodda yeterli bilgi yok.",
    "cwe ve satir: yalnız 'var' için. Birden çok açık varsa en önemlisini yaz, diğerlerini gerekçede belirt. Örnek: CWE-089, 14 ya da 14-16.",
    "gerekce: bir iki cümle; hangi veri hangi işleme nasıl ulaşıyor. 'yok' için de neden yok, yaz.",
    "baslangic / bitis: örneği açınca ve bitirince saati gir. Excel'de Ctrl+Shift+: (iki nokta) o anki saati yazar.",
    "mola_dk: örneğin ortasında ara verdiysen kaç dakika; vermediysen boş bırak.",
    "Bitince: kaydet, Excel'i kapat, python scripts/ana_4_etiketle.py --parti <N> --bitir çalıştır ve iki dosyayı commit'le.",
]


def dakika(b, s):
    """Başlangıç ve bitişten dakika. Yalnız saat yazıldıysa gece yarısını geçen süreyi de hesaplar. Okunamazsa None."""
    try:  # etiketleme sayfası tarihi de yazar: 30.12.2026 14:05
        return round((datetime.strptime(yazi(s), "%d.%m.%Y %H:%M") - datetime.strptime(yazi(b), "%d.%m.%Y %H:%M"))
                     .total_seconds() / 60)
    except ValueError:
        pass
    def oku(x):
        if isinstance(x, (datetime, time)):
            return x.hour * 60 + x.minute
        m = re.fullmatch(r"(\d{1,2})[:.](\d{2})(?::\d{2})?", yazi(x))
        return int(m[1]) * 60 + int(m[2]) if m else None
    b, s = oku(b), oku(s)
    return None if b is None or s is None else (s - b) % 1440


def main():
    a = parti_oku(__doc__, ("--bitir", "doldurulan tabloyu denetler ve CSV'ye çevirir"))
    klasor = veri_klasoru(a.parti)
    tablo = klasor / "labels_insan.xlsx"
    ornekler = gecerli_ornekler(a.parti)
    if not a.bitir:
        excel_yaz(tablo, "etiketler", [{"sample_id": s} for s in ornekler], GENISLIK,
                  set(GENISLIK) - {"sample_id"}, {"acik": ["var", "yok", "belirsiz"]}, YONERGE)
        print(f"Oluşturuldu: {goster(tablo)} ({len(ornekler)} örnek). Önce 'yonerge' sayfasını okuyun.")
        return

    if not tablo.exists():
        raise SystemExit(f"{goster(tablo)} yok. Önce bu komutu --bitir olmadan çalıştırın.")
    satirlar, hatalar = [], []
    for r in excel_oku(tablo, "etiketler"):
        sid, acik, cwe = r["sample_id"], yazi(r["acik"]).lower(), yazi(r["cwe"]).upper()
        m = re.fullmatch(r"(?:CWE-?)?\s*(\d+)", cwe)
        sure = dakika(r["baslangic"], r["bitis"])
        mola = yazi(r.get("mola_dk")) or "0"
        if sure is not None and (not mola.isdigit() or int(mola) > sure):
            hatalar.append(f"{sid}: mola_dk geçersiz")
        elif sure is not None:
            sure -= int(mola)
        if acik not in ("var", "yok", "belirsiz"):
            hatalar.append(f"{sid}: 'acik' boş ya da geçersiz")
        if acik == "var" and not (m and yazi(r["satir"])):
            hatalar.append(f"{sid}: 'var' için cwe ve satir gerekli")
        if not yazi(r["gerekce"]):
            hatalar.append(f"{sid}: gerekce boş")
        if sure is None:
            hatalar.append(f"{sid}: baslangic/bitis eksik ya da okunamadı (örnek: 14:05)")
        satirlar.append({"sample_id": sid, "acik": acik, "cwe": f"CWE-{int(m[1]):03d}" if m else "",
                         "satir": yazi(r["satir"]), "gerekce": yazi(r["gerekce"]), "sure_dk": sure})
    if {r["sample_id"] for r in satirlar} != set(ornekler):
        hatalar.append("Tablodaki örnekler üretilen kodlarla aynı değil")
    if hatalar:
        raise SystemExit("CSV yazılmadı. Düzeltilecekler:\n  " + "\n  ".join(hatalar))
    csv_yaz(klasor / "labels_insan.csv", satirlar)
    toplam = sum(r["sure_dk"] for r in satirlar)
    print(f"{len(satirlar)} etiket: {dict(Counter(r['acik'] for r in satirlar))} | "
          f"toplam {toplam} dk, örnek başına {toplam / len(satirlar):.1f} dk")
    print(f"Yazıldı: {goster(klasor / 'labels_insan.csv')}\nŞimdi commit'leyin; sonraki adım commit'i denetler.")


if __name__ == "__main__":
    main()
