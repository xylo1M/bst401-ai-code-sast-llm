"""Hafta-8'de kendi bilgisayarımda yapılacak işleri sırayla yürütür; her biten işi ayrı commit'ler.

1. Kural seti karşılaştırmasının tekrarı             kendiliğinden
2. Parti 1'in 1. tur etiketleri                      etiketleme sayfasından inen dosyayı bulur, denetler, kaydeder
   (aynı dosyadaki CWE-078_codeql_1 gerekçesi        ayrı commit olarak kaydedilir)
3. 10 istemin orijinal metinle karşılaştırılması     etiketler kaydedilince sayfayı açar; kararı ben veririm
4. Koşul C'nin ikinci modelle denemesi               Groq anahtarı ister; atlanabilir

Yeniden çalıştırılabilir: biten işi tekrarlamaz, sırada ne olduğunu yazar.
Kullanım: python scripts/hafta8_kontrol.py
"""
import json
import os
import subprocess
import sys
import webbrowser
from pathlib import Path

from ana_ortak import ROOT, commitlenmis_mi, excel_oku, veri_klasoru, yazi

KURAL = ROOT / "results" / "kural_seti_karsilastirma" / "tekrar"
DENEME = ROOT / "results" / "kosul_c_deneme" / "gpt-oss"
P1 = veri_klasoru(1)
ORTAM = {**os.environ, "PYTHONUTF8": "1",
         "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")}


def calistir(betik, *arg):
    print(f"\n=== {betik} {' '.join(arg)}", flush=True)
    return subprocess.run([sys.executable, str(ROOT / "scripts" / betik), *arg], cwd=ROOT, env=ORTAM).returncode == 0


def git(*arg):
    return subprocess.run(["git", *arg], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")


def commit(mesaj, *yollar):
    """Yalnız verilen dosyaları commit'ler."""
    yollar = [Path(y).relative_to(ROOT).as_posix() for y in yollar]
    git("add", "--", *yollar)
    r = git("commit", "-m", mesaj, "--", *yollar)
    if r.returncode:
        raise SystemExit(f"Commit yapılamadı:\n{r.stdout}{r.stderr}")
    print(f"Kaydedildi (commit): {mesaj}")


def indirilen(ad):
    """Tarayıcının indirdiği dosya: İndirilenler, Masaüstü ya da proje klasöründeki en yeni <ad>.json (ad (1).json da olur)."""
    ev = Path.home()
    yerler = [ev / "Downloads", ev / "Desktop", ev / "OneDrive" / "Desktop", ev / "OneDrive" / "Masaüstü", ROOT]
    bulunan = [d for y in yerler if y.exists() for d in (*y.glob(f"{ad}.json"), *y.glob(f"{ad} (*).json"))]
    return max(bulunan, key=lambda d: d.stat().st_mtime) if bulunan else None


def dolu(tablo, sayfa, sutun):
    """Tablonun kaç satırı doldurulmuş: (dolu, toplam)."""
    satirlar = excel_oku(tablo, sayfa)
    return sum(bool(yazi(r[sutun])) for r in satirlar), len(satirlar)


def kural_seti():
    if commitlenmis_mi(KURAL / "ozet.txt"):
        return "bitti"
    if calistir("ana_0_kural_seti.py") and calistir("kural_seti_karsilastir.py", "--tekrar"):
        commit("Kural seti karşılaştırmasını kendi bilgisayarımda tekrarladım", KURAL)
        return "bitti"
    return "HATA: yukarıdaki mesaja bakın"


def ikinci_model():
    if commitlenmis_mi(DENEME / "ozet.csv"):
        return "bitti"
    if not os.environ.get("GROQ_API_KEY"):
        print("\nİkinci model denemesi için ücretsiz Groq anahtarı gerekir (console.groq.com/keys). Hafta-8 için şart değil.")
        if input("Anahtarın hazır mı? (e/h): ").strip().lower() != "e":
            return "atlandı (Groq anahtarı gerekir)"
    if calistir("kosul_c_deneme.py", "--model", "gpt-oss"):
        commit("Koşul C denemesi, ikinci model: aynı 11 uyarı gpt-oss-120b ile", DENEME)
        return "bitti"
    return "yarım kaldı; bu dosyayı yeniden çalıştırınca sürer"


def gerekce_078(dosya):
    """Etiketleme sayfasının sonunda yazdığım CWE-078_codeql_1 gerekçesi referans dosyasına geçer (karar değişmez)."""
    if json.loads(dosya.read_text(encoding="utf-8-sig")).get("ek") and calistir("nihai_etiketler.py"):
        yollar = [ROOT / "results" / "etiket_karsilastirma" / "ayrisan_kararlar.xlsx", ROOT / "data" / "labels_nihai.csv"]
        if git("status", "--porcelain", "--", "data/labels_nihai.csv").stdout.strip():
            commit("CWE-078_codeql_1 gerekçemi tam cümleyle yeniden yazdım (karar aynı)", *yollar)


def etiketler():
    if commitlenmis_mi(P1 / "labels_insan.csv"):
        return "bitti"
    dosya, tablo = indirilen("parti1_etiketler"), P1 / "labels_insan.xlsx"
    if dosya:
        print(f"\nBulundu: {dosya}")
        if not calistir("etiket_sayfasi.py", "--parti", "1", "--al", str(dosya)):
            return "HATA: yukarıdaki mesaja bakın"
    else:
        n, toplam = dolu(tablo, "etiketler", "acik") if tablo.exists() else (0, 30)
        if n < toplam:
            return "SENDE: Parti1_etiketleme.html sayfasını bitir" + (f" (Excel'de {n}/{toplam} dolu)" if n else "")
    if calistir("ana_4_etiketle.py", "--parti", "1", "--bitir"):
        commit("Parti 1: 1. tur etiketlerim (yapay zekâ kullanmadan)", tablo, P1 / "labels_insan.csv")
        if dosya:
            gerekce_078(dosya)
        return "bitti"
    return "HATA: yukarıda yazan satırları düzelt"


def istemler():
    if not commitlenmis_mi(P1 / "labels_insan.csv"):
        return "etiketler bitince açılacak"
    if commitlenmis_mi(P1 / "istem_denetimi.csv"):
        return "bitti"
    dosya = indirilen("parti1_istem_denetimi")
    if not dosya:
        sayfa = ROOT / "Parti1_istem_denetimi.html"
        if not calistir("istem_denetimi.py", "--parti", "1", "--cikti", str(sayfa)):
            return "HATA: internet bağlantısını denetle"
        webbrowser.open(sayfa.as_uri())
        input("\nTarayıcıda açılan sayfada 10 istemi işaretle, dosyayı indir, sonra burada Enter'a bas... ")
        dosya = indirilen("parti1_istem_denetimi")
    if dosya and calistir("istem_denetimi.py", "--parti", "1", "--al", str(dosya)):
        commit("İstem seçimini denetledim: 10 istemi orijinal metinle elle karşılaştırdım", P1 / "istem_denetimi.csv")
        return "bitti"
    return "SENDE: Parti1_istem_denetimi.html sayfasını bitir"


def main():
    isler = [("Kural seti tekrarı", kural_seti), ("Parti 1 etiketleri", etiketler),
             ("10 istemin denetimi", istemler), ("İkinci model denemesi", ikinci_model)]
    durum = [(ad, f()) for ad, f in isler]
    print("\n" + "=" * 60 + "\nDURUM")
    for i, (ad, d) in enumerate(durum, 1):
        print(f"  {i}. {ad:22}: {d}")
    print("=" * 60)
    if git("log", "--oneline", "origin/main..HEAD").stdout.strip():
        if input("\nKaydedilenler GitHub'a gönderilsin mi? (e/h): ").strip().lower() == "e":
            r = git("push", "origin", "HEAD:main")
            print("Gönderildi." if r.returncode == 0 else f"Gönderilemedi:\n{r.stderr}")


if __name__ == "__main__":
    main()
