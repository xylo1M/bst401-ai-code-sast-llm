"""Hafta-8'in bilgisayar başında yapılacak adımlarını sırayla çalıştırır.

1. Koşul C denemesi (5 örnek, 11 uyarı)       -> commit
2. Semgrep kural setinin kurulması
3. Parti 1: Gemini'ye 30 kod ürettirme         -> commit
4. Parti 1: Bandit ve Semgrep taraması         -> commit
5. Boş etiket tablosu (labels_insan.xlsx)
6. Sorup onay alırsa GitHub'a gönderme

Anahtarı bir kez, ekranda göstermeden sorar; dosyaya yazmaz. Yarıda kalırsa yeniden çalıştırılır,
biten adımlar tekrar edilmez. Etiketleri doldurmaz; onları ben veririm.

Kullanım: python scripts/hafta8_calistir.py
"""
import os
import subprocess
import sys
from pathlib import Path

import gemini
from ana_ortak import csv_oku, sonuc_klasoru, veri_klasoru

ROOT = Path(__file__).resolve().parents[1]


def calistir(ortam, betik, *arg):
    print(f"\n=== {betik} {' '.join(arg)}", flush=True)
    if subprocess.run([sys.executable, str(ROOT / "scripts" / betik), *arg], cwd=ROOT, env=ortam).returncode:
        raise SystemExit(f"\n{betik} tamamlanmadı. Yukarıdaki mesajı okuyun; aynı komutla kaldığı yerden sürer.")


def git(*arg):
    return subprocess.run(["git", *arg], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")


def commit(mesaj, *yollar):
    """Yalnız verilen yolları commit'ler; etiket tablosu gibi başka dosyalara dokunmaz."""
    git("add", "--", *yollar)
    if git("diff", "--cached", "--quiet", "--", *yollar).returncode == 0:
        return
    r = git("commit", "-m", mesaj, "--", *yollar)
    if r.returncode:
        raise SystemExit(f"Commit yapılamadı:\n{r.stdout}{r.stderr}")
    print(f"Commit: {mesaj}")


def main():
    ortam = {**os.environ, "PYTHONUTF8": "1",
             "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")}
    ortam["GEMINI_API_KEY"] = gemini.anahtar_al()

    calistir(ortam, "kosul_c_deneme.py")
    commit("Koşul C denemesi: 5 örnek, 11 uyarı, gerçek Gemini çağrısıyla ölçüm", "results/kosul_c_deneme")
    calistir(ortam, "ana_0_kural_seti.py")
    calistir(ortam, "ana_2_kod_uret.py", "--parti", "1")
    commit("Parti 1: Gemini ile üretilen 30 kod, istemler ve ham yanıtlar",
           *(f"data/ana_deney/parti1/{ad}" for ad in ("kodlar", "uretim.jsonl", "uretim_ozet.csv")))
    if not (sonuc_klasoru(1) / "uyarilar.csv").exists():
        calistir(ortam, "ana_3_tara.py", "--parti", "1")
        commit("Parti 1: Bandit ve Semgrep ham çıktıları", "results/ana_deney/parti1")
    if not (veri_klasoru(1) / "labels_insan.xlsx").exists():
        calistir(ortam, "ana_4_etiketle.py", "--parti", "1")

    c = csv_oku(ROOT / "results" / "kosul_c_deneme" / "ozet.csv")
    uretim = csv_oku(veri_klasoru(1) / "uretim_ozet.csv")
    uyari = csv_oku(sonuc_klasoru(1) / "uyarilar.csv")
    ort = lambda alan: sum(float(r[alan]) for r in c) / len(c)
    print("\n" + "=" * 70)
    print("ÖZET (rapora girecek sayılar)")
    print(f"Koşul C denemesi: {len(c)} çağrı, model {c[0]['model']} | ortalama girdi {ort('girdi_token'):.0f}, "
          f"çıktı {ort('cikti_token'):.0f}, düşünme {ort('dusunme_token'):.0f} token | ortalama {ort('sure_sn'):.1f} sn | "
          f"toplam {sum(float(r['maliyet_usd']) for r in c):.4f} $")
    for r in c:
        print(f"  {r['sample_id']:18} {r['arac']:8} satır {r['satir']:>3} etiket {r['ornek_etiketi']:9} -> {r['llm_karar']}")
    print(f"Parti 1 üretim: {sum(r['durum'] == 'tamam' for r in uretim)}/{len(uretim)} geçerli kod, "
          f"toplam {sum(float(r['maliyet_usd']) for r in uretim):.4f} $")
    print(f"Parti 1 tarama: Bandit {sum(u['arac'] == 'Bandit' for u in uyari)}, "
          f"Semgrep {sum(u['arac'] == 'Semgrep' for u in uyari)}, toplam {len(uyari)} uyarı")
    print("=" * 70)

    if input("\nCommit'ler GitHub'a gönderilsin mi? (e/h): ").strip().lower() == "e":
        r = git("push", "origin", "HEAD:main")
        print("Gönderildi." if r.returncode == 0 else f"Gönderilemedi:\n{r.stderr}")
    print("Sırada: data/ana_deney/parti1/labels_insan.xlsx dosyasını kendiniz doldurun.")


if __name__ == "__main__":
    main()
