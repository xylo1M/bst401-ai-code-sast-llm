"""Ana deney, adım 7: yanlış pozitif sayısı, Koşul A ile Koşul C'nin ve iki doğrulayıcı modelin karşılaştırması.

Ölçütler data/ana_deney/on_kayit.md dosyasında, veri toplanmadan önce yazıldı. Ölçüm birimi uyarıdır.
- Koşul A: aracın bütün uyarıları kabul edilir.
- Koşul C: modelin "yanlış alarm" dediği uyarılar elenir; "gerçek açık", "belirsiz" ve biçim hatası kalır.
- İnsan kararı "belirsiz" olan uyarılar oranlara ve McNemar testine girmez, sayısı ayrıca yazılır.
Oranların yanındaki aralık %95 Wilson güven aralığıdır; az sayıda uyarıyla ne kadar geniş olduğuna bakın.

Henüz karar ya da Koşul C yoksa eldeki kadarını yazar.
Kullanım: python scripts/ana_7_ozet.py --parti 1
          python scripts/ana_7_ozet.py --parti 1 2      # iki parti birlikte
Çıktı   : results/ana_deney/parti<N>/ozet.txt ya da results/ana_deney/parti1_2/ozet.txt
"""
import argparse
from math import comb, sqrt

from ana_ortak import ROOT, csv_oku, gecerli_ornekler, goster, sonuc_klasoru, veri_klasoru

ARACLAR = ["Bandit", "Semgrep"]
MODELLER = {"gemini": "gemini-3.6-flash", "gpt-oss": "gpt-oss-120b"}


def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 1.0
    p, d = k / n, 1 + z * z / n
    orta, yari = p + z * z / (2 * n), z * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (orta - yari) / d), min(1.0, (orta + yari) / d)


def oran(k, n):
    if not n:
        return f"{k}/{n} (hesaplanamaz)"
    alt, ust = wilson(k, n)
    return f"{k}/{n} ({k / n:.2f}; %95 GA {alt:.2f}-{ust:.2f})"


def mcnemar(b, c):
    """Kesin (binom) McNemar testi, iki yönlü p. b ve c: yalnız birinin doğru bildiği çift sayıları."""
    n = b + c
    return 1.0 if n == 0 else min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def oku(partiler):
    """Partilerin uyarılarını, insan kararlarını ve model sonuçlarını birleştirir."""
    uyarilar, karar, llm = [], {}, {m: {} for m in MODELLER}
    for n in partiler:
        cikti = sonuc_klasoru(n)
        if not (cikti / "uyarilar.csv").exists():
            raise SystemExit(f"Önce: python scripts/ana_3_tara.py --parti {n}")
        uyarilar += [{**u, "no": (n, u["uyari_no"])} for u in csv_oku(cikti / "uyarilar.csv")]
        yol = veri_klasoru(n) / "uyari_kararlari.csv"
        if yol.exists():
            karar.update({(n, r["uyari_no"]): r["karar"] for r in csv_oku(yol)})
        for m in MODELLER:
            yol = cikti / f"kosul_c_{m}.csv"
            if yol.exists():
                llm[m].update({(n, r["uyari_no"]): r for r in csv_oku(yol)})
    return uyarilar, karar, llm


def kosul_a(uyarilar, karar):
    satirlar = ["Koşul A: yalnız statik analiz"]
    for arac in ARACLAR + ["Toplam"]:
        k = [karar[u["no"]] for u in uyarilar if arac in ("Toplam", u["arac"])]
        d, y = k.count("dogru"), k.count("yanlis_alarm")
        satirlar.append(f"  {arac:8} doğru {d:3} | yanlış alarm {y:3} | belirsiz {k.count('belirsiz'):3} | "
                        f"kesinlik {oran(d, d + y)}")
    yanlis = sum(v == "yanlis_alarm" for v in karar.values())
    alt, ust = wilson(yanlis // 2, yanlis)
    return satirlar + ["", f"Koşul C ölçülebilir mi? {yanlis} yanlış alarm var. Model bunların yarısını elese "
                           f"%95 güven aralığı {alt:.2f}-{ust:.2f} olur."]


def kosul_c(uyarilar, karar, sonuc, ad):
    satirlar = ["", f"Koşul C: statik analiz + {ad}"]
    for arac in ARACLAR + ["Toplam"]:
        grup = [(karar[u["no"]], sonuc[u["no"]]["llm_karar"]) for u in uyarilar if arac in ("Toplam", u["arac"])]
        d = [m for h, m in grup if h == "dogru"]
        y = [m for h, m in grup if h == "yanlis_alarm"]
        d_kalan, y_kalan = sum(m != "yanlış alarm" for m in d), sum(m != "yanlış alarm" for m in y)
        satirlar += [f"  {arac}",
                     f"    Elenen yanlış alarm   {oran(len(y) - y_kalan, len(y))}",
                     f"    Korunan doğru uyarı   {oran(d_kalan, len(d))}",
                     f"    Kesinlik              {oran(d_kalan, d_kalan + y_kalan)}"]
    r = [sonuc[u["no"]] for u in uyarilar]
    ort = lambda alan: sum(float(x[alan]) for x in r) / len(r)
    maliyet = sum(float(x["maliyet_usd"]) for x in r)
    return satirlar + [
        f"  'belirsiz' dediği uyarı: {sum(x['llm_karar'] == 'belirsiz' for x in r)}, "
        f"biçim hatası: {sum(x['llm_karar'] == 'biçim hatası' for x in r)}",
        f"  Çağrı {len(r)} | ortalama süre {ort('sure_sn'):.1f} sn | ortalama token: girdi {ort('girdi_token'):.0f}, "
        f"çıktı {ort('cikti_token'):.0f}, düşünme {ort('dusunme_token'):.0f} | maliyet {maliyet:.4f} $"]


def iki_model(uyarilar, karar, llm):
    a, b = MODELLER
    ciftler = [(karar[u["no"]], llm[a][u["no"]]["llm_karar"], llm[b][u["no"]]["llm_karar"]) for u in uyarilar]
    elendi = lambda m: m == "yanlış alarm"
    n = len(ciftler)
    satirlar = ["", f"İki model karşılaştırması: {MODELLER[a]} ve {MODELLER[b]}",
                f"  Aynı karar (gerçek açık / yanlış alarm / belirsiz)  {oran(sum(x == y for _, x, y in ciftler), n)}",
                f"  Aynı sonuç (uyarı elendi / kaldı)                   "
                f"{oran(sum(elendi(x) == elendi(y) for _, x, y in ciftler), n)}",
                "  McNemar (kesin test). Doğru sonuç: yanlış alarmı elemek ya da doğru uyarıyı korumak.",
                f"    {'':22}{'ikisi de doğru':>15}{'yalnız gemini':>15}{'yalnız gpt-oss':>16}{'ikisi de yanlış':>17}{'p':>8}"]
    for ad, grup in (("Bütün uyarılar (ana)", ("dogru", "yanlis_alarm")), ("Yanlış alarmlar", ("yanlis_alarm",)),
                     ("Doğru uyarılar", ("dogru",))):
        t = [(elendi(x) == (h == "yanlis_alarm"), elendi(y) == (h == "yanlis_alarm")) for h, x, y in ciftler if h in grup]
        s = [t.count(x) for x in ((True, True), (True, False), (False, True), (False, False))]
        satirlar.append(f"    {ad:22}{s[0]:>15}{s[1]:>15}{s[2]:>16}{s[3]:>17}{mcnemar(s[1], s[2]):>8.3f}")
        if ad.endswith("(ana)") and s[1] + s[2] < 6:
            satirlar.append("      Modellerin ayrıldığı uyarı 6'dan az: p < 0,05 çıkması mümkün değil, sonuç yalnız betimseldir.")
    return satirlar


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--parti", type=int, nargs="+", required=True)
    partiler = sorted(set(p.parse_args().parti))
    uyarilar, karar, llm = oku(partiler)
    n_kod = sum(len(gecerli_ornekler(n)) for n in partiler)
    satirlar = [f"Parti {', '.join(map(str, partiler))}: {n_kod} kod, {len(uyarilar)} uyarı "
                f"({len({(u['no'][0], u['sample_id']) for u in uyarilar})} kodda)", ""]

    if not all(u["no"] in karar for u in uyarilar):
        for arac in ARACLAR:
            satirlar.append(f"{arac}: {sum(u['arac'] == arac for u in uyarilar)} uyarı")
        satirlar.append("Uyarı kararları tamam değil; yanlış pozitif sayısı en çok toplam uyarı sayısı kadar olabilir.")
    else:
        satirlar += kosul_a(uyarilar, karar)
        tamam = [m for m in MODELLER if all(u["no"] in llm[m] for u in uyarilar)]
        for m in tamam:
            satirlar += kosul_c(uyarilar, karar, llm[m], MODELLER[m])
        if len(tamam) == len(MODELLER):
            satirlar += iki_model(uyarilar, karar, llm)
        elif any(llm.values()):
            eksik = [MODELLER[m] for m in MODELLER if m not in tamam]
            satirlar += ["", f"Koşul C'si tamamlanmamış model: {', '.join(eksik)}"]

    yol = ROOT / "results" / "ana_deney" / ("parti" + "_".join(map(str, partiler))) / "ozet.txt"
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    print("\n".join(satirlar))
    print(f"\nYazıldı: {goster(yol)}")


if __name__ == "__main__":
    main()
