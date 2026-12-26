"""Ana deney, adım 0: Semgrep kural setini sabit bir sürümden kurar.

Kurallar Semgrep'in resmî deposundan (github.com/semgrep/semgrep-rules), data/ana_deney/semgrep_kilit.json
dosyasında yazan commit'ten indirilir. Kapsam: python/ klasöründe category = security olan kurallar.
Kaynak dosyaların SHA-256 özeti kilitteki değerle aynı değilse betik durur. Böylece herkes, ne zaman
çalıştırırsa çalıştırsın, aynı kurallarla tarama yapar.

Kural dosyası depoya konmaz: Semgrep Rules License v1.0 kuralların dağıtılmasına izin vermiyor
(https://semgrep.dev/legal/rules-license). Depoda yalnız commit kimliği ve özet durur.

Çıktı   : kurallar/semgrep_python_security.yaml  (.gitignore'da)
Kullanım: python scripts/ana_0_kural_seti.py
"""
import hashlib
import io
import json
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

import yaml  # Bandit ile birlikte kurulur

ROOT = Path(__file__).resolve().parents[1]
KILIT = ROOT / "data" / "ana_deney" / "semgrep_kilit.json"
KURALLAR = ROOT / "kurallar" / "semgrep_python_security.yaml"


def kaynak_dosyalari(zip_verisi):
    """python/ altındaki kural dosyalarını {yol: içerik} olarak, ada göre sıralı döndürür."""
    dosyalar = {}
    with zipfile.ZipFile(io.BytesIO(zip_verisi)) as z:
        for ad in z.namelist():
            yol = PurePosixPath(*PurePosixPath(ad).parts[1:])  # ilk klasör: semgrep-rules-<commit>
            if yol.parts[:1] == ("python",) and yol.suffix in (".yaml", ".yml") and ".test." not in yol.name:
                dosyalar[yol.as_posix()] = z.read(ad)
    return dict(sorted(dosyalar.items()))


def ozet(dosyalar):
    h = hashlib.sha256()
    for yol, icerik in dosyalar.items():
        h.update(yol.encode() + b"\0" + icerik + b"\0")
    return h.hexdigest()


def kurallari_birlestir(dosyalar):
    """Güvenlik kurallarını tek listede toplar; kimlikleri Semgrep Registry'deki biçime getirir."""
    kurallar = []
    for yol, icerik in dosyalar.items():
        onek = ".".join(PurePosixPath(yol).with_suffix("").parts)
        for kural in yaml.safe_load(icerik).get("rules", []):
            if (kural.get("metadata") or {}).get("category") == "security":
                kurallar.append({**kural, "id": f"{onek}.{kural['id']}"})
    return kurallar


def main():
    kilit = json.loads(KILIT.read_text(encoding="utf-8"))
    adres = f"https://codeload.github.com/{kilit['depo']}/zip/{kilit['commit']}"
    print(f"İndiriliyor: {adres}")
    with urllib.request.urlopen(adres, timeout=300) as r:
        dosyalar = kaynak_dosyalari(r.read())
    bulunan = ozet(dosyalar)
    if bulunan != kilit["sha256"]:
        raise SystemExit(f"Kural dosyaları kilitle aynı değil.\n  beklenen {kilit['sha256']}\n  bulunan  {bulunan}")
    kurallar = kurallari_birlestir(dosyalar)
    if len(kurallar) != kilit["kural_sayisi"]:
        raise SystemExit(f"Kural sayısı {len(kurallar)}, kilitte {kilit['kural_sayisi']} yazıyor.")
    KURALLAR.parent.mkdir(exist_ok=True)
    baslik = (f"# Kaynak: https://github.com/{kilit['depo']} commit {kilit['commit']}\n"
              "# Semgrep Rules License v1.0. Kural kimliklerinin başına dosya yolu eklendi; başka değişiklik yok.\n")
    KURALLAR.write_text(baslik + yaml.safe_dump({"rules": kurallar}, sort_keys=False, allow_unicode=True,
                                                width=10**9), encoding="utf-8", newline="\n")
    print(f"Tamam: {len(kurallar)} kural, SHA-256 kilitle aynı. Yazıldı: {KURALLAR.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
