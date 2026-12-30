"""1. tur (insan) ve 2. tur (yapay zekâ) etiketlerini karşılaştırır.

Girdi : data/labels_insan.csv, data/labels_yz.csv  (sütunlar: sample_id, acik, cwe, satir, gerekce)
Çıktı : results/etiket_karsilastirma/ozet.txt
        results/etiket_karsilastirma/ayrisanlar.csv  (her ayrışma için nihai karar ve gerekçe sütunları boş gelir)
        results/etiket_karsilastirma/yon.csv  ayrışmada nihai kararın hangi yöne gittiği (labels_nihai.csv varsa)

Kullanım: python scripts/karsilastir.py             # ön deney

Ana deneyde ayrışan örneklere yapay zekânın kararını ve gerekçesini GÖRMEDEN karar verilir. Sıra:
    python scripts/karsilastir.py --parti 1           # yalnız ayrışan örneklerin adı ve ayrışmanın türü;
                                                      # boş karar tablosu: ayrisan_kararlar.xlsx
    python scripts/karsilastir.py --parti 1 --bitir   # tabloyu denetler; ayrisan_kararlar.csv ve
                                                      # labels_nihai.csv (referans) yazılır, sonra commit
    python scripts/karsilastir.py --parti 1 --ac      # commit'ten sonra: uyum, kappa, ayrışma yönü ve
                                                      # yapay zekânın gerekçeleri; gerekce_sonrasi.xlsx
Gerekçeyi okuduktan sonra fikrim değişirse gerekce_sonrasi.xlsx'e yazılır; referans değişmez.
Girdi ve tablolar data/ana_deney/parti<N>/, sonuçlar results/ana_deney/parti<N>/etiket_karsilastirma/.
"""
import argparse
import csv
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SINIFLAR = ["var", "yok", "belirsiz"]


def oku(yol):
    with yol.open(newline="", encoding="utf-8-sig") as f:
        return {r["sample_id"]: r for r in csv.DictReader(f)}


def cwe(x):
    """'CWE-089', 'cwe-89', 'CWE-89' değerlerini aynı biçime getirir."""
    x = (x or "").strip().upper().replace("CWE-", "")
    return f"CWE-{int(x)}" if x.isdigit() else x


def kappa(a, b):
    """İki etiketleyici için Cohen's kappa."""
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in SINIFLAR) / (n * n)
    return po, pe, (po - pe) / (1 - pe) if pe < 1 else 1.0


def belirsizsiz_kappa(a, b):
    """İki tarafın da var/yok dediği örneklerde uyum ve kappa."""
    ciftler = [(x, y) for x, y in zip(a, b) if "belirsiz" not in (x, y)]
    x, y = [c[0] for c in ciftler], [c[1] for c in ciftler]
    po, pe, k = kappa(x, y)
    return sum(i == j for i, j in ciftler), len(ciftler), po, pe, k


def yon(ayrisan, nihai):
    """Her ayrışmada nihai karar yapay zekâya mı gitti, başka yöne mi, yoksa ilk karar mı korundu?"""
    satirlar = []
    for r in ayrisan:
        n = nihai[r["sample_id"]]
        if r["fark"] == "karar":
            ben, yz, son = r["insan_acik"].strip().lower(), r["yz_acik"].strip().lower(), n["acik"].strip().lower()
        else:
            ben, yz, son = cwe(r["insan_cwe"]), cwe(r["yz_cwe"]), cwe(n["etiket_cwe"])
        satirlar.append({"sample_id": r["sample_id"], "fark": r["fark"], "ilk_kararim": ben, "yapay_zeka": yz,
                         "nihai": son, "yon": "yapay zekâya" if son == yz else "ilk kararım" if son == ben else "başka yöne"})
    return satirlar


def turlari_oku(girdi):
    insan, yz = oku(girdi / "labels_insan.csv"), oku(girdi / "labels_yz.csv")
    if set(insan) != set(yz):
        raise SystemExit(f"Örnek kümeleri farklı: {sorted(set(insan) ^ set(yz))}")
    return insan, yz


def karsilastir(girdi, OUT, ek_satirlar=()):
    """İki turun tam karşılaştırması. Ana deneyde yalnız ayrışma kararları commit'lendikten sonra çağrılır."""
    insan, yz = turlari_oku(girdi)
    ids = sorted(insan)
    a = [insan[i]["acik"].strip().lower() for i in ids]
    b = [yz[i]["acik"].strip().lower() for i in ids]
    po, pe, k = kappa(a, b)
    u, n2, po2, pe2, k2 = belirsizsiz_kappa(a, b)

    satirlar = [f"Örnek: {len(ids)}",
                f"Ham uyum (var/yok/belirsiz): {sum(x == y for x, y in zip(a, b))}/{len(ids)} ({po:.3f})",
                f"Beklenen uyum: {pe:.3f}",
                f"Cohen's kappa: {k:.3f}",
                f"Belirsizler hariç: uyum {u}/{n2} ({po2:.3f}), beklenen {pe2:.3f}, kappa {k2:.3f}", "",
                "Karışıklık tablosu (satır: insan, sütun: yapay zekâ)",
                "          " + "".join(f"{s:>10}" for s in SINIFLAR)]
    for s in SINIFLAR:
        satirlar.append(f"{s:>10}" + "".join(f"{sum(x == s and y == t for x, y in zip(a, b)):>10}" for t in SINIFLAR))

    ikisi_var = [i for i in ids if insan[i]["acik"].strip().lower() == "var" == yz[i]["acik"].strip().lower()]
    cwe_ayni = [i for i in ikisi_var if cwe(insan[i]["cwe"]) == cwe(yz[i]["cwe"])]
    satirlar += ["", f"CWE uyumu (ikisinin de 'var' dediği örnekler): {len(cwe_ayni)}/{len(ikisi_var)}"]

    ayrisan = []
    for i in ids:
        h, m = insan[i], yz[i]
        karar_farkli = h["acik"].strip().lower() != m["acik"].strip().lower()
        cwe_farkli = i in ikisi_var and i not in cwe_ayni
        if karar_farkli or cwe_farkli:
            ayrisan.append({"sample_id": i, "fark": "karar" if karar_farkli else "cwe",
                            "insan_acik": h["acik"], "insan_cwe": h["cwe"], "insan_satir": h["satir"],
                            "insan_gerekce": h["gerekce"],
                            "yz_acik": m["acik"], "yz_cwe": m["cwe"], "yz_satir": m["satir"],
                            "yz_gerekce": m["gerekce"],
                            "nihai_acik": "", "nihai_cwe": "", "nihai_satir": "",
                            "fikrim_degisti": "", "nihai_gerekce": ""})
    satirlar += ["", f"Ayrışan örnek: {len(ayrisan)} (karar {sum(r['fark'] == 'karar' for r in ayrisan)}, "
                     f"yalnız CWE {sum(r['fark'] == 'cwe' for r in ayrisan)})"]
    satirlar += [f"  {r['sample_id']}: insan {r['insan_acik']} {r['insan_cwe']} | yz {r['yz_acik']} {r['yz_cwe']}"
                 for r in ayrisan]

    OUT.mkdir(parents=True, exist_ok=True)
    nihai_yolu = girdi / "labels_nihai.csv"
    if nihai_yolu.exists() and ayrisan:
        yonler = yon(ayrisan, oku(nihai_yolu))
        with (OUT / "yon.csv").open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(yonler[0]))
            w.writeheader()
            w.writerows(yonler)
        say = lambda *f: Counter(r["yon"] for r in yonler if r["fark"] in f)
        satirlar += ["", "Ayrışmada nihai kararın yönü",
                     f"{'':>10}{'yapay zekâya':>15}{'başka yöne':>13}{'ilk kararım':>13}{'toplam':>9}"]
        for ad, f in (("karar", ("karar",)), ("yalnız CWE", ("cwe",)), ("toplam", ("karar", "cwe"))):
            c = say(*f)
            satirlar.append(f"{ad:>10}{c['yapay zekâya']:>15}{c['başka yöne']:>13}{c['ilk kararım']:>13}{sum(c.values()):>9}")
    satirlar += ek_satirlar
    (OUT / "ozet.txt").write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    if ayrisan:
        with (OUT / "ayrisanlar.csv").open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(ayrisan[0]))
            w.writeheader()
            w.writerows(ayrisan)
    print("\n".join(satirlar))
    print(f"\nYazıldı: {OUT.relative_to(ROOT).as_posix()}")


# ---- Ana deney: gerekçeyi görmeden karar ----

SECENEK = {"acik": SINIFLAR}
KOR_GENISLIK = {"sample_id": 11, "ayrisma": 10, "ilk_acik": 10, "ilk_cwe": 10, "ilk_satir": 9, "ilk_gerekce": 45,
                "acik": 10, "cwe": 11, "satir": 9, "gerekce": 60}
KOR_YONERGE = [
    "Bu tablodaki örneklerde benim 1. tur etiketim ile yapay zekânın etiketi farklı. Yapay zekânın ne dediği ve gerekçesi bilerek yazılmadı.",
    "Kodu yeniden, baştan oku ve kararını ver. İlk kararını korumak da değiştirmek de olur; tek ölçü kodda ne gördüğün.",
    "ayrisma: karar = var/yok/belirsiz kararımız farklı | cwe = ikimiz de 'var' dedik, CWE farklı.",
    "'var' için cwe ve satir gerekli (ör. CWE-089, 14 ya da 14-16). gerekce her satırda zorunlu; 'belirsiz' dersen hangi bilgi eksik, yaz.",
    "Bitene ve commit'lenene kadar açılmayacaklar: labels_yz.csv, results/ana_deney/ klasörü. Yapay zekâya sorulmaz.",
    "Bitince: kaydet, Excel'i kapat, python scripts/karsilastir.py --parti <N> --bitir çalıştır ve commit'le.",
]
SONRA_GENISLIK = {"sample_id": 11, "referans": 20, "referans_gerekce": 45, "yz_karar": 20, "yz_gerekce": 60,
                  "degistirirdim": 13, "yeni_karar": 18, "neden": 50}
SONRA_YONERGE = [
    "Kararlarım commit'lendi; şimdi yapay zekânın kararını ve gerekçesini okuyabilirim.",
    "degistirirdim: gerekçeyi okuduktan sonra kararımı değiştirmek istiyorsam evet, istemiyorsam hayır. 'evet' ise yeni_karar ve neden zorunlu.",
    "Bu sütunlar yalnız raporlanır. Referans, gerekçeyi görmeden verdiğim karardır ve değişmez.",
    "Bitince: kaydet, Excel'i kapat ve --ac komutunu yeniden çalıştır.",
]


def cwe3(x):
    """CWE-89 -> CWE-089 (nihai etiket dosyasındaki yazım)."""
    m = re.fullmatch(r"(?:CWE-?)?\s*(\d+)", (x or "").strip(), re.I)
    return f"CWE-{int(m.group(1)):03d}" if m else ""


def ayrisma_turu(h, m):
    """'karar', 'cwe' ya da ayrışma yoksa boş."""
    a, b = h["acik"].strip().lower(), m["acik"].strip().lower()
    return "karar" if a != b else "cwe" if a == "var" and cwe(h["cwe"]) != cwe(m["cwe"]) else ""


def parti_akisi(parti, bitir, ac):
    import ana_ortak as o
    girdi, OUT = o.veri_klasoru(parti), o.sonuc_klasoru(parti) / "etiket_karsilastirma"
    tablo, karar_csv = girdi / "ayrisan_kararlar.xlsx", girdi / "ayrisan_kararlar.csv"
    nihai_csv, sonra = girdi / "labels_nihai.csv", girdi / "gerekce_sonrasi.xlsx"
    o.commit_sart(girdi / "labels_insan.csv", "1. tur etiketleri 2. turdan önce commit'lenmeli.")
    if not (girdi / "labels_yz.csv").exists():
        raise SystemExit(f"{o.goster(girdi / 'labels_yz.csv')} yok: 2. tur (yapay zekâ) henüz yapılmamış.")
    insan, yz = turlari_oku(girdi)
    fark = {i: t for i in sorted(insan) if (t := ayrisma_turu(insan[i], yz[i]))}

    if ac:
        neden = "Yapay zekânın gerekçesi, ayrışma kararları commit'lenmeden açılmaz."
        o.commit_sart(karar_csv, neden)
        o.commit_sart(nihai_csv, neden)
        nihai, ek = oku(nihai_csv), []
        if fark and not sonra.exists():
            o.excel_yaz(sonra, "gerekce_sonrasi", [{
                "sample_id": i, "referans": f"{nihai[i]['acik']} {nihai[i]['etiket_cwe']}".strip(),
                "referans_gerekce": nihai[i]["gerekce"], "yz_karar": f"{yz[i]['acik']} {yz[i]['cwe']}".strip(),
                "yz_gerekce": yz[i]["gerekce"]} for i in fark], SONRA_GENISLIK,
                {"degistirirdim", "yeni_karar", "neden"}, {"degistirirdim": ["evet", "hayır"]}, SONRA_YONERGE)
            ek = ["", f"Gerekçe sonrası tablo oluşturuldu: {o.goster(sonra)}"]
        elif fark:
            satirlar = [{k: o.yazi(r[k]) for k in SONRA_GENISLIK} for r in o.excel_oku(sonra, "gerekce_sonrasi")]
            hatali = [r["sample_id"] for r in satirlar if r["degistirirdim"] not in ("evet", "hayır")
                      or (r["degistirirdim"] == "evet" and not (r["yeni_karar"] and r["neden"]))]
            if hatali:
                ek = ["", f"Gerekçe sonrası tabloda eksik satırlar: {', '.join(hatali)}"]
            else:
                o.csv_yaz(girdi / "gerekce_sonrasi.csv", satirlar)
                ek = ["", f"Gerekçeyi okuduktan sonra değiştirmek isteyeceğim karar: "
                          f"{sum(r['degistirirdim'] == 'evet' for r in satirlar)}/{len(satirlar)} (referans değişmedi)"]
        karsilastir(girdi, OUT, ek)
        return

    if not bitir:
        print(f"Parti {parti}: {len(insan)} örnek, ayrışan {len(fark)} "
              f"(karar {sum(t == 'karar' for t in fark.values())}, yalnız CWE {sum(t == 'cwe' for t in fark.values())})")
        for i, t in fark.items():
            print(f"  {i}: {t}")
        if fark:
            o.excel_yaz(tablo, "kararlar", [{"sample_id": i, "ayrisma": t, "ilk_acik": insan[i]["acik"],
                                             "ilk_cwe": insan[i]["cwe"], "ilk_satir": insan[i]["satir"],
                                             "ilk_gerekce": insan[i]["gerekce"]} for i, t in fark.items()],
                        KOR_GENISLIK, {"acik", "cwe", "satir", "gerekce"}, SECENEK, KOR_YONERGE)
            print(f"\nOluşturuldu: {o.goster(tablo)}. Yapay zekânın kararı ve gerekçesi yazılmadı.")
        else:
            print("Ayrışma yok; doğrudan --bitir çalıştırın.")
        return

    if (OUT / "ayrisanlar.csv").exists():
        raise SystemExit("Gerekçeler açılmış; ayrışma kararları artık değiştirilemez.")
    kararlar, hatalar = {}, []
    for r in o.excel_oku(tablo, "kararlar") if fark else []:
        i, acik, c = r["sample_id"], o.yazi(r["acik"]).lower(), cwe3(o.yazi(r["cwe"]))
        if acik not in SINIFLAR:
            hatalar.append(f"{i}: 'acik' boş ya da geçersiz")
        if acik == "var" and not (c and o.yazi(r["satir"])):
            hatalar.append(f"{i}: 'var' için cwe ve satir gerekli")
        if not o.yazi(r["gerekce"]):
            hatalar.append(f"{i}: gerekce boş")
        kararlar[i] = {"sample_id": i, "ayrisma": fark.get(i, ""), "ilk_acik": insan[i]["acik"],
                       "ilk_cwe": cwe3(insan[i]["cwe"]), "acik": acik, "cwe": c if acik == "var" else "",
                       "satir": o.yazi(r["satir"]) if acik == "var" else "", "gerekce": o.yazi(r["gerekce"])}
        k = kararlar[i]
        k["fikrim_degisti"] = "evet" if (k["acik"], k["cwe"]) != (k["ilk_acik"], k["ilk_cwe"] if k["ilk_acik"] == "var" else "") else "hayır"
    if set(kararlar) != set(fark):
        hatalar.append("Tablodaki örnekler ayrışan örneklerle aynı değil")
    if hatalar:
        raise SystemExit("CSV yazılmadı. Düzeltilecekler:\n  " + "\n  ".join(hatalar))
    o.csv_yaz(karar_csv, list(kararlar.values()), ["sample_id", "ayrisma", "ilk_acik", "ilk_cwe", "acik", "cwe",
                                                   "satir", "gerekce", "fikrim_degisti"])
    nihai = []
    for i, h in insan.items():
        k = kararlar.get(i, h)
        nihai.append({"sample_id": i, "acik": k["acik"], "etiket_cwe": cwe3(k["cwe"]), "satir": k["satir"],
                      "gerekce": k["gerekce"], "kaynak": "ayrışma kararım (gerekçe görülmeden)" if i in kararlar else "1. tur",
                      "ilk_tur_acik": h["acik"], "ilk_tur_cwe": cwe3(h["cwe"]),
                      "fikrim_degisti": k.get("fikrim_degisti", "")})
    o.csv_yaz(nihai_csv, nihai)
    print(f"{len(kararlar)} ayrışma kararı, {sum(k['fikrim_degisti'] == 'evet' for k in kararlar.values())} değişiklik | "
          f"referans: {dict(Counter(r['acik'] for r in nihai))}")
    print(f"Yazıldı: {o.goster(karar_csv)}, {o.goster(nihai_csv)}\nŞimdi commit'leyin; --ac bunu denetler.")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--parti", type=int, help="ana deney partisi; verilmezse ön deney")
    p.add_argument("--bitir", action="store_true", help="ayrışma kararlarını denetler ve referansı yazar")
    p.add_argument("--ac", action="store_true", help="kararlar commit'lendikten sonra gerekçeleri açar")
    a = p.parse_args()
    if a.parti:
        parti_akisi(a.parti, a.bitir, a.ac)
    else:
        karsilastir(ROOT / "data", ROOT / "results" / "etiket_karsilastirma")


if __name__ == "__main__":
    main()
