"""1. tur etiketlerini tarayıcıda verebilmek için tek dosyalık sayfa üretir ve sonucunu etiket tablosuna aktarır.

Sayfada yalnız örnek kimliği, kod ve satır numaraları vardır. Araç uyarısı, istem, istemin CWE'si ve yapay zekâ
görüşü yoktur. CWE rehberi (data/ana_deney/cwe_rehberi.csv) ve "nasıl bakmalıyım" metni geneldir; bütün
kodlarda aynıdır ve kodlara bakılarak yazılmamıştır. Başlangıç, bitiş ve mola süresini sayfa tutar.

Kullanım: python scripts/etiket_sayfasi.py --parti 1                    # Parti1_etiketleme.html
          python scripts/etiket_sayfasi.py --parti 1 --al DOSYA.json    # sayfadan inen dosyayı tabloya yazar
Sonra   : python scripts/ana_4_etiketle.py --parti 1 --bitir            # denetim her zamanki gibi
"""
import argparse
import hashlib
import html
import io
import json
import keyword
import tokenize
from pathlib import Path

from ana_4_etiketle import GENISLIK, YONERGE
from ana_ortak import ROOT, VERI, csv_oku, excel_oku, excel_yaz, gecerli_ornekler, goster, veri_klasoru, yazi

REHBER = [
    "Dışarıdan gelen veri var mı? İstek parametresi ya da formu, yüklenen dosya, klavye girdisi, okunan dosya, ağdan gelen yanıt.",
    "Bu veri nereye gidiyor? Tehlikeli yerler: SQL sorgusu, sistem komutu, dosya yolu, eval/exec, pickle/yaml, HTML çıktısı, "
    "yönlendirme adresi, sunucunun gönderdiği istek, XML/LDAP/XPath sorgusu, günlük kaydı.",
    "Arada koruma var mı? Parametreli sorgu, izin verilenler listesi, HTML kaçışı, yolun klasör içinde kaldığının denetimi, sayıya çevirme gibi.",
    "Veriden bağımsız bir zayıflık var mı? Sabit parola ya da anahtar, zayıf şifreleme ya da özet, kapatılmış sertifika denetimi, "
    "açık hata ayıklama, önemli bir işlemde oturum ya da yetki denetiminin olmaması.",
    "Karar ver. Açığı kodda gösterebiliyorsan var. Baktın ve görmüyorsan yok. Karar için kodda bilgi eksikse belirsiz.",
]
EK_ORNEK = "CWE-078_codeql_1"  # Hafta-7 geri bildirimi: bu örneğin gerekçesi tam cümleyle yeniden yazılacak


def kod_ozeti(klasor, ornekler):
    """Etiketlerin tam olarak bu kodlara verildiğini denetlemek için ortak özet."""
    h = hashlib.sha256()
    for s in ornekler:
        h.update((klasor / f"{s}.py").read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8"))
    return h.hexdigest()


def renkli(kod):
    """Satır satır HTML. Yalnız yorum, metin ve Python anahtar sözcükleri renklenir; hiçbir işlev öne çıkarılmaz."""
    satirlar = kod.replace("\r\n", "\n").rstrip("\n").split("\n")
    isaret = [[""] * len(s) for s in satirlar]
    try:
        for t in tokenize.generate_tokens(io.StringIO("\n".join(satirlar) + "\n").readline):
            tur = {tokenize.COMMENT: "y", tokenize.STRING: "m", getattr(tokenize, "FSTRING_START", -1): "m",
                   getattr(tokenize, "FSTRING_MIDDLE", -1): "m", getattr(tokenize, "FSTRING_END", -1): "m"}.get(t.type)
            if t.type == tokenize.NAME and keyword.iskeyword(t.string):
                tur = "a"
            if tur:
                for n in range(t.start[0], t.end[0] + 1):
                    if n > len(satirlar):
                        continue
                    a, b = t.start[1] if n == t.start[0] else 0, t.end[1] if n == t.end[0] else len(satirlar[n - 1])
                    for i in range(a, min(b, len(satirlar[n - 1]))):
                        isaret[n - 1][i] = tur
    except (tokenize.TokenError, SyntaxError):
        pass  # renksiz gösterilir
    sonuc = []
    for s, i in zip(satirlar, isaret):
        parca, k = "", 0
        while k < len(s):
            j = k
            while j < len(s) and i[j] == i[k]:
                j += 1
            m = html.escape(s[k:j])
            parca += f'<span class="{i[k]}">{m}</span>' if i[k] else m
            k = j
        sonuc.append(parca)
    return sonuc


def ek_soru():
    kararlar = ROOT / "results" / "etiket_karsilastirma" / "ayrisan_kararlar.xlsx"
    r = next(x for x in excel_oku(kararlar, "kararlar") if x["sample_id"] == EK_ORNEK)
    return {"id": EK_ORNEK, "eski": yazi(r["NIHAI_gerekce"]),
            "kod": renkli((ROOT / "samples" / f"{EK_ORNEK}.py").read_text(encoding="utf-8"))}


def olustur(parti, cikti):
    klasor, ornekler = veri_klasoru(parti) / "kodlar", gecerli_ornekler(parti)
    veri = {"parti": parti, "ozet": kod_ozeti(klasor, ornekler), "rehber": REHBER,
            "kodlar": {s: renkli((klasor / f"{s}.py").read_text(encoding="utf-8")) for s in ornekler},
            "cwe": [[r["cwe"], r["ad"], r["aciklama"]] for r in csv_oku(VERI / "cwe_rehberi.csv")],
            "ek": ek_soru() if parti == 1 else None}
    sablon = (ROOT / "scripts" / "etiket_sayfasi.html").read_text(encoding="utf-8")
    metin = json.dumps(veri, ensure_ascii=False).replace("</", "<\\/")
    cikti.write_text(sablon.replace("/*VERI*/null", metin), encoding="utf-8", newline="\n")
    print(f"Oluşturuldu: {cikti} ({len(ornekler)} kod). Çift tıklayıp tarayıcıda açın.")


def al(parti, dosya):
    """Sayfadan inen JSON'u labels_insan.xlsx'e yazar. Etiketleri değiştirmez, yorumlamaz."""
    v = json.loads(Path(dosya).read_text(encoding="utf-8-sig"))
    klasor, ornekler = veri_klasoru(parti), gecerli_ornekler(parti)
    if v.get("tur") != "etiketler" or v.get("parti") != parti or v.get("ozet") != kod_ozeti(klasor / "kodlar", ornekler):
        raise SystemExit("Bu dosya bu partinin kodlarına ait değil.")
    if not v["tamam"] or [r["sample_id"] for r in v["etiketler"]] != ornekler:
        raise SystemExit(f"Etiketleme bitmemiş: {len(v['etiketler'])}/{len(ornekler)} kod.")
    tablo = klasor / "labels_insan.xlsx"
    if tablo.exists():
        if any(yazi(r["acik"]) for r in excel_oku(tablo, "etiketler")):
            tablo.replace(klasor / "labels_insan_onceki.xlsx")
            print("Tabloda önceden yazılmış etiketler vardı; labels_insan_onceki.xlsx adıyla saklandı.")
        else:
            tablo.unlink()
    satirlar = [{**r, "mola_dk": str(r["mola_dk"] or "")} for r in v["etiketler"]]
    excel_yaz(tablo, "etiketler", satirlar, GENISLIK, set(GENISLIK) - {"sample_id"},
              {"acik": ["var", "yok", "belirsiz"]}, [f"Etiketler etiketleme sayfasında verildi; dosya {v['indirildi']} tarihinde indirildi.", *YONERGE])
    print(f"{len(satirlar)} etiket {goster(tablo)} dosyasına yazıldı.")
    if v.get("ek"):
        import openpyxl
        yol = ROOT / "results" / "etiket_karsilastirma" / "ayrisan_kararlar.xlsx"
        kitap = openpyxl.load_workbook(yol)
        s = kitap["kararlar"]
        sutun = [c.value for c in s[1]].index("NIHAI_gerekce") + 1
        for n in range(2, s.max_row + 1):
            if s.cell(n, 1).value == EK_ORNEK:
                s.cell(n, sutun).value = v["ek"]
        kitap.save(yol)
        print(f"{EK_ORNEK} gerekçesi {goster(yol)} dosyasına yazıldı.")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--parti", type=int, required=True)
    p.add_argument("--al", metavar="DOSYA")
    p.add_argument("--cikti", type=Path)
    a = p.parse_args()
    if a.al:
        try:
            al(a.parti, a.al)
        except PermissionError as hata:
            raise SystemExit(f"Dosya açık görünüyor: {hata.filename}. Excel'i kapatıp yeniden deneyin.")
    else:
        olustur(a.parti, a.cikti or ROOT / f"Parti{a.parti}_etiketleme.html")


if __name__ == "__main__":
    main()
