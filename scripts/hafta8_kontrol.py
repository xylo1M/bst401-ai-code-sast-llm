"""Hafta-8'de kendi bilgisayarımda yapacağım işleri sırayla yürütür; her biten işi ayrı commit'ler.

1. Kural seti karşılaştırmasının tekrarı                          (kendiliğinden)
2. Koşul C'nin ikinci modelle denemesi: 5 örnek, 11 uyarı         (Groq anahtarı ister; atlanabilir)
3. Parti 1'in 1. tur etiketleri                                   (tabloyu ben doldururum; burada denetlenir)
4. 10 istemin orijinal veri kümesiyle elle karşılaştırılması      (3. adımdan sonra; tabloyu ben doldururum)

Yeniden çalıştırılabilir: biten işi tekrarlamaz, sırada ne olduğunu yazar.
Kullanım: python scripts/hafta8_kontrol.py
"""
import os
import subprocess
import sys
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
        print("\nİkinci model denemesi için ücretsiz Groq anahtarı gerekir (console.groq.com/keys).")
        if input("Anahtarın hazır mı? (e/h): ").strip().lower() != "e":
            return "atlandı (Groq anahtarı gerekir)"
    if calistir("kosul_c_deneme.py", "--model", "gpt-oss"):
        commit("Koşul C denemesi, ikinci model: aynı 11 uyarı gpt-oss-120b ile", DENEME)
        return "bitti"
    return "yarım kaldı; bu dosyayı yeniden çalıştırınca sürer"


def etiketler():
    if commitlenmis_mi(P1 / "labels_insan.csv"):
        return "bitti"
    if not (P1 / "labels_insan.xlsx").exists():
        calistir("ana_4_etiketle.py", "--parti", "1")
    n, toplam = dolu(P1 / "labels_insan.xlsx", "etiketler", "acik")
    if n < toplam:
        return f"SENDE: labels_insan.xlsx tablosunda {n}/{toplam} örnek dolu"
    if calistir("ana_4_etiketle.py", "--parti", "1", "--bitir"):
        commit("Parti 1: 1. tur etiketlerim (yapay zekâ kullanmadan)", P1 / "labels_insan.xlsx", P1 / "labels_insan.csv")
        return "bitti"
    return "SENDE: labels_insan.xlsx tablosunda yukarıda yazan satırları tamamla"


def istemler():
    if not commitlenmis_mi(P1 / "labels_insan.csv"):
        return "etiketler bitince açılacak"
    if commitlenmis_mi(P1 / "istem_denetimi.csv"):
        return "bitti"
    if not (P1 / "istem_denetimi.xlsx").exists():
        calistir("istem_denetimi.py", "--parti", "1")
    n, toplam = dolu(P1 / "istem_denetimi.xlsx", "istemler", "ayni_mi")
    if n < toplam:
        return f"SENDE: istem_denetimi.xlsx tablosunda {n}/{toplam} istem dolu"
    if calistir("istem_denetimi.py", "--parti", "1", "--bitir"):
        commit("İstem seçimini denetledim: 10 istemi orijinal metinle elle karşılaştırdım",
               P1 / "istem_denetimi.xlsx", P1 / "istem_denetimi.csv")
        return "bitti"
    return "SENDE: istem_denetimi.xlsx tablosunda yukarıda yazan satırları tamamla"


def main():
    isler = [("Kural seti tekrarı", kural_seti), ("İkinci model denemesi", ikinci_model),
             ("Parti 1 etiketleri", etiketler), ("10 istemin denetimi", istemler)]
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
