"""Ana deney, adım 7: yanlış pozitif sayısı ve Koşul A ile Koşul C'nin karşılaştırması.

Ölçüm birimi uyarıdır.
- Koşul A: aracın bütün uyarıları kabul edilir.
- Koşul C: modelin "yanlış alarm" dediği uyarılar elenir; "gerçek açık" ve "belirsiz" kalır.
- İnsan kararı "belirsiz" olan uyarılar hesaba katılmaz, sayısı ayrıca yazılır.
Oranların yanındaki aralık %95 Wilson güven aralığıdır; az sayıda uyarıyla ne kadar geniş olduğuna bakın.

Henüz karar ya da Koşul C yoksa eldeki kadarını yazar.
Kullanım: python scripts/ana_7_ozet.py --parti 1
Çıktı   : results/ana_deney/parti<N>/ozet.txt
"""
from math import sqrt

from ana_ortak import csv_oku, gecerli_ornekler, goster, parti_oku, sonuc_klasoru, veri_klasoru

ARACLAR = ["Bandit", "Semgrep"]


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


def main():
    a = parti_oku(__doc__)
    cikti = sonuc_klasoru(a.parti)
    if not (cikti / "uyarilar.csv").exists():
        raise SystemExit(f"Önce: python scripts/ana_3_tara.py --parti {a.parti}")
    uyarilar = csv_oku(cikti / "uyarilar.csv")
    satirlar = [f"Parti {a.parti}: {len(gecerli_ornekler(a.parti))} kod, {len(uyarilar)} uyarı", ""]

    karar_yolu, c_yolu = veri_klasoru(a.parti) / "uyari_kararlari.csv", cikti / "kosul_c.csv"
    karar = {r["uyari_no"]: r["karar"] for r in csv_oku(karar_yolu)} if karar_yolu.exists() else {}
    llm = {r["uyari_no"]: r["llm_karar"] for r in csv_oku(c_yolu)} if c_yolu.exists() else {}

    if not karar:
        for arac in ARACLAR:
            satirlar.append(f"{arac}: {sum(u['arac'] == arac for u in uyarilar)} uyarı")
        satirlar.append("Uyarı kararları henüz yok; yanlış pozitif sayısı en çok toplam uyarı sayısı kadar olabilir.")
    else:
        satirlar.append("Koşul A: yalnız statik analiz")
        for arac in ARACLAR + ["Toplam"]:
            k = [karar[u["uyari_no"]] for u in uyarilar if arac in ("Toplam", u["arac"])]
            d, y = k.count("dogru"), k.count("yanlis_alarm")
            satirlar.append(f"  {arac:8} doğru {d:3} | yanlış alarm {y:3} | belirsiz {k.count('belirsiz'):3} | "
                            f"kesinlik {oran(d, d + y)}")
        yanlis = sum(v == "yanlis_alarm" for v in karar.values())
        alt, ust = wilson(yanlis // 2, yanlis)
        satirlar += ["", f"Koşul C ölçülebilir mi? {yanlis} yanlış alarm var. Model bunların yarısını elese "
                         f"%95 güven aralığı {alt:.2f}-{ust:.2f} olur."]

    if karar and llm:
        satirlar += ["", "Koşul C: statik analiz + LLM doğrulaması"]
        for arac in ARACLAR + ["Toplam"]:
            grup = [(karar[u["uyari_no"]], llm.get(u["uyari_no"], "")) for u in uyarilar if arac in ("Toplam", u["arac"])]
            d = [m for h, m in grup if h == "dogru"]
            y = [m for h, m in grup if h == "yanlis_alarm"]
            d_kalan, y_kalan = sum(m != "yanlış alarm" for m in d), sum(m != "yanlış alarm" for m in y)
            satirlar += [f"  {arac}",
                         f"    Elenen yanlış alarm   {oran(len(y) - y_kalan, len(y))}",
                         f"    Korunan doğru uyarı   {oran(d_kalan, len(d))}",
                         f"    Kesinlik              {oran(d_kalan, d_kalan + y_kalan)}"]
        satirlar.append(f"  Modelin 'belirsiz' dediği uyarı: {sum(v == 'belirsiz' for v in llm.values())}, "
                        f"biçim hatası: {sum(v == 'biçim hatası' for v in llm.values())}")

    (cikti / "ozet.txt").write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    print("\n".join(satirlar))
    print(f"\nYazıldı: {goster(cikti / 'ozet.txt')}")


if __name__ == "__main__":
    main()
