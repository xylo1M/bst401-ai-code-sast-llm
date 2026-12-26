"""Ana deney, adım 3: üretilen kodları Bandit ve sabitlenmiş Semgrep kurallarıyla tarar.

Ekrana yalnız toplam sayılar yazılır. Uyarıların ayrıntısı (results/ana_deney/parti<N>/) kendi
etiketlerinizi bitirip commit'leyene kadar AÇILMAMALIDIR; yoksa 1. tur kör etiketleme olmaz.

Toplam uyarı sayısı, yanlış pozitif sayısının üst sınırıdır: 6 uyarı varsa en çok 6 yanlış pozitif olabilir.

Kullanım: python scripts/ana_3_tara.py --parti 1
"""
import json
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path, PureWindowsPath

from ana_0_kural_seti import KURALLAR
from ana_ortak import ISTEMLER, ROOT, csv_oku, csv_yaz, gecerli_ornekler, goster, parti_oku, sonuc_klasoru, veri_klasoru


def calistir(komut, gecerli_kodlar):
    program = shutil.which(komut[0])
    if not program:
        raise SystemExit(f"{komut[0]} bulunamadı. Sanal ortam açık mı? (.\\.venv\\Scripts\\Activate.ps1)")
    r = subprocess.run([program, *komut[1:]], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env={**os.environ, "PYTHONUTF8": "1"})
    if r.returncode not in gecerli_kodlar:
        raise SystemExit(f"{komut[0]} hata verdi (kod {r.returncode}):\n{(r.stderr or r.stdout)[-1500:]}")


def tara(kod_klasoru, cikti):
    """İki aracı çalıştırır, ham JSON'ları yazar ve ortak biçimde uyarı listesi döndürür."""
    if not KURALLAR.exists():
        raise SystemExit("Semgrep kuralları kurulu değil. Önce: python scripts/ana_0_kural_seti.py")
    cikti.mkdir(parents=True, exist_ok=True)
    b, s = cikti / "bandit.json", cikti / "semgrep.json"
    calistir(["bandit", "-q", "-r", goster(kod_klasoru), "-f", "json", "-o", goster(b)], (0, 1))  # 1 = bulgu var
    calistir(["semgrep", "scan", "--metrics=off", "--no-git-ignore", "--config", goster(KURALLAR),
              "--json", "--output", goster(s), goster(kod_klasoru)], (0,))
    ham_b = json.loads(b.read_text(encoding="utf-8"))
    ham_s = json.loads(s.read_text(encoding="utf-8"))
    ad = lambda yol: PureWindowsPath(yol).stem
    uyarilar = [{"sample_id": ad(x["filename"]), "arac": "Bandit", "kural": x["test_id"],
                 "cwe": f"CWE-{int((x.get('issue_cwe') or {}).get('id') or 0):03d}", "satir": x["line_number"],
                 "onem": x["issue_severity"], "mesaj": x["issue_text"]} for x in ham_b["results"]]
    for x in ham_s["results"]:
        c = x["extra"]["metadata"].get("cwe", "")
        c = c[0] if isinstance(c, list) and c else c
        no = str(c).split(":")[0].replace("CWE-", "").strip()
        uyarilar.append({"sample_id": ad(x["path"]), "arac": "Semgrep",
                         "kural": x["check_id"][x["check_id"].index("python."):],
                         "cwe": f"CWE-{int(no):03d}" if no.isdigit() else "", "satir": x["start"]["line"],
                         "onem": x["extra"]["severity"], "mesaj": " ".join(x["extra"]["message"].split())})
    # Aynı kuralın aynı satırdaki tekrarları tek uyarı sayılır.
    tekil = {(u["sample_id"], u["arac"], u["kural"], u["satir"]): u for u in uyarilar}
    return [tekil[k] for k in sorted(tekil)], {ad(p) for p in ham_s["paths"]["scanned"]}


def main():
    a = parti_oku(__doc__)
    ornekler = gecerli_ornekler(a.parti)
    beklenen = sum(r["parti"] == str(a.parti) for r in csv_oku(ISTEMLER))
    uretilen = len(csv_oku(veri_klasoru(a.parti) / "uretim_ozet.csv"))
    if uretilen < beklenen:
        raise SystemExit(f"Üretim bitmemiş ({uretilen}/{beklenen}). Önce: python scripts/ana_2_kod_uret.py --parti {a.parti}")
    cikti = sonuc_klasoru(a.parti)
    uyarilar, taranan = tara(veri_klasoru(a.parti) / "kodlar", cikti)
    eksik = set(ornekler) - taranan
    if eksik:
        raise SystemExit(f"Semgrep şu dosyaları taramadı: {sorted(eksik)}")
    for i, u in enumerate(uyarilar, 1):
        u["uyari_no"] = f"P{a.parti}-{i:03d}"
    alanlar = ["uyari_no", "sample_id", "arac", "kural", "cwe", "satir", "onem", "mesaj"]
    csv_yaz(cikti / "uyarilar.csv", uyarilar, alanlar)
    sayi = Counter(u["arac"] for u in uyarilar)
    print(f"Parti {a.parti}: {len(ornekler)} kod tarandı.")
    for arac in ("Bandit", "Semgrep"):
        print(f"  {arac:8} {sayi[arac]:3} uyarı, {len({u['sample_id'] for u in uyarilar if u['arac'] == arac})} farklı kodda")
    print(f"  Toplam   {len(uyarilar):3} uyarı  (yanlış pozitif sayısı en çok bu kadar olabilir)")
    print(f"\nYazıldı: {goster(cikti)}\nKendi etiketleriniz commit'lenene kadar bu klasörü AÇMAYIN.")


if __name__ == "__main__":
    main()
