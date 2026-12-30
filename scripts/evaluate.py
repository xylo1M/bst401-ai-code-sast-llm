"""Bandit ve Semgrep'i referans etiketlere göre değerlendirir.

Girdi : data/labels_nihai.csv (ya da --etiket ile labels_insan.csv), results/processed/findings.csv, data/cwe_mapping.csv
Çıktı : results/processed/ altında
    sample_predictions.csv  örnek düzeyinde araç kararları
    metrics.csv             örnek düzeyi TP/FP/FN/TN, kesinlik, duyarlılık, F1, doğruluk
    cwe_predictions.csv     açık içeren örneklerde beklenen CWE'nin bulunup bulunmadığı
    cwe_metrics.csv         CWE düzeyi duyarlılık (eşleştirmeli ve aracın kendi CWE'siyle)
    cwe_by_category.csv     CWE kategorisine göre tespit sayıları

Kurallar
- Etiket değerleri: var / yok / belirsiz. "belirsiz" örnekler hesaba katılmaz.
- Örnek düzeyi: aracın bir örnekte en az bir uyarısı varsa araç o örneği pozitif sayar.
- CWE düzeyi: yalnız "var" etiketli örnekler. Aracın o örnekteki uyarılarından birinin
  CWE'si etiketteki CWE ile aynıysa "bulundu" sayılır.
    * eslestirmeli: Bandit için data/cwe_mapping.csv'deki proje_cwe kullanılır.
    * arac_cwe    : her iki araç için de aracın kendi verdiği CWE kullanılır.
  Semgrep için iki varyant aynıdır (Semgrep'te elle eşleştirme yapılmadı).

Kullanım: python scripts/evaluate.py                         # referans: labels_nihai.csv
          python scripts/evaluate.py --etiket labels_insan   # referans: yalnız 1. tur etiketlerim
              çıktı results/processed/labels_insan/ klasörüne yazılır
"""
import argparse
import csv
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VARSAYILAN = "labels_nihai"
MAPPING = ROOT / "data" / "cwe_mapping.csv"
FINDINGS = ROOT / "results" / "processed" / "findings.csv"
PROCESSED = ROOT / "results" / "processed"
TOOLS = ["Bandit", "Semgrep"]
VALID = {"var": True, "yok": False}


def read(path):
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def write(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def ratio(a, b):
    return round(a / b, 4) if b else 0.0


def etiketleri_oku(ad):
    """labels_insan.csv'de sütun adı 'cwe' ve yazım CWE-89'dur; ortak biçime (etiket_cwe, CWE-089) getirir."""
    rows = read(ROOT / "data" / f"{ad}.csv")
    for r in rows:
        if "etiket_cwe" not in r:
            m = re.fullmatch(r"CWE-(\d+)", r["cwe"].strip(), re.I)
            r["etiket_cwe"] = f"CWE-{int(m.group(1)):03d}" if m else r["cwe"].strip()
    return rows


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--etiket", default=VARSAYILAN, choices=[VARSAYILAN, "labels_insan"])
    etiket = p.parse_args().etiket
    OUT = PROCESSED if etiket == VARSAYILAN else PROCESSED / etiket
    OUT.mkdir(parents=True, exist_ok=True)
    if not FINDINGS.exists():
        raise SystemExit("Önce python scripts/normalize.py çalıştırın.")
    labels = etiketleri_oku(etiket)
    findings = read(FINDINGS)
    mapping = {(r["tool"], r["rule_id"]): r["proje_cwe"] for r in read(MAPPING)}

    truth, ambiguous = {}, []
    for r in labels:
        value = r["acik"].strip().lower()
        if value == "belirsiz":
            ambiguous.append(r["sample_id"])
        elif value in VALID:
            truth[r["sample_id"]] = VALID[value]
        else:
            raise SystemExit(f"Geçersiz etiket: {r['sample_id']} = {r['acik']}")

    by_sample = defaultdict(list)
    for f in findings:
        by_sample[(f["tool"], f["sample_id"])].append(f)

    # ---- Örnek düzeyi ----
    predictions = []
    for sid, actual in truth.items():
        row = {"sample_id": sid, "etiket": "var" if actual else "yok"}
        for tool in TOOLS:
            row[tool] = "pozitif" if by_sample[(tool, sid)] else "negatif"
        predictions.append(row)
    write(OUT / "sample_predictions.csv", predictions)

    metrics = []
    for tool in TOOLS:
        tp = sum(truth[p["sample_id"]] and p[tool] == "pozitif" for p in predictions)
        fp = sum(not truth[p["sample_id"]] and p[tool] == "pozitif" for p in predictions)
        fn = sum(truth[p["sample_id"]] and p[tool] == "negatif" for p in predictions)
        tn = sum(not truth[p["sample_id"]] and p[tool] == "negatif" for p in predictions)
        precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
        f1 = round(2 * tp / (2 * tp + fp + fn), 4) if tp else 0.0
        metrics.append({
            "tool": tool, "n": len(truth), "TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "precision": precision, "precision_kesir": f"{tp}/{tp + fp}",
            "recall": recall, "recall_kesir": f"{tp}/{tp + fn}",
            "F1": f1,
            "accuracy": ratio(tp + tn, len(truth)), "accuracy_kesir": f"{tp + tn}/{len(truth)}",
        })
    write(OUT / "metrics.csv", metrics)

    # ---- CWE düzeyi ----
    def cwes(tool, sid, mapped):
        found = set()
        for f in by_sample[(tool, sid)]:
            cwe = mapping.get((tool, f["rule_id"]), f["cwe"]) if (mapped and tool == "Bandit") else f["cwe"]
            if cwe:
                found.add(cwe)
        return found

    expected = {r["sample_id"]: r["etiket_cwe"].strip() for r in labels if r["acik"].strip().lower() == "var"}
    cwe_rows = []
    for sid, cwe in expected.items():
        row = {"sample_id": sid, "etiket_cwe": cwe}
        for tool in TOOLS:
            mapped, native = cwes(tool, sid, True), cwes(tool, sid, False)
            row[f"{tool}_cwe"] = ";".join(sorted(mapped))
            row[f"{tool}_bulundu"] = "evet" if cwe in mapped else "hayır"
            row[f"{tool}_bulundu_arac_cwe"] = "evet" if cwe in native else "hayır"
        cwe_rows.append(row)
    write(OUT / "cwe_predictions.csv", cwe_rows)

    n_pos = len(cwe_rows)
    cwe_metrics = []
    for tool in TOOLS:
        for variant, col in (("eslestirmeli", f"{tool}_bulundu"), ("arac_cwe", f"{tool}_bulundu_arac_cwe")):
            hit = sum(r[col] == "evet" for r in cwe_rows)
            cwe_metrics.append({"tool": tool, "varyant": variant, "acik_iceren_ornek": n_pos,
                                "dogru_cwe": hit, "kacirilan": n_pos - hit,
                                "cwe_recall": ratio(hit, n_pos), "kesir": f"{hit}/{n_pos}"})
    write(OUT / "cwe_metrics.csv", cwe_metrics)

    groups = defaultdict(lambda: {"ornek": 0, "Bandit": 0, "Semgrep": 0, "ikisi": 0, "hicbiri": 0})
    for r in cwe_rows:
        g = groups[r["etiket_cwe"]]
        b, s = r["Bandit_bulundu"] == "evet", r["Semgrep_bulundu"] == "evet"
        g["ornek"] += 1; g["Bandit"] += b; g["Semgrep"] += s
        g["ikisi"] += b and s; g["hicbiri"] += not (b or s)
    write(OUT / "cwe_by_category.csv", [{"cwe": c, **v} for c, v in sorted(groups.items())])

    # ---- Ekran özeti ----
    print(f"Referans: data/{etiket}.csv")
    print(f"Etiketler: {len(labels)} örnek | değerlendirilen {len(truth)} "
          f"(var {sum(truth.values())}, yok {len(truth) - sum(truth.values())}) | "
          f"belirsiz, dışarıda: {len(ambiguous)} ({', '.join(ambiguous)})")
    print("\nÖrnek düzeyi")
    print(f"{'Araç':8} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3}  {'Kesinlik':>14} {'Duyarlılık':>14} {'F1':>7} {'Doğruluk':>14}")
    for m in metrics:
        print(f"{m['tool']:8} {m['TP']:>3} {m['FP']:>3} {m['FN']:>3} {m['TN']:>3}  "
              f"{m['precision_kesir']:>6} ({m['precision']:.4f}) {m['recall_kesir']:>6} ({m['recall']:.4f}) "
              f"{m['F1']:.4f} {m['accuracy_kesir']:>6} ({m['accuracy']:.4f})")
    print("\nCWE düzeyi (açık içeren örnekler)")
    for m in cwe_metrics:
        print(f"{m['tool']:8} {m['varyant']:13} {m['kesir']:>6} ({m['cwe_recall']:.4f})")
    print(f"\nÇıktılar: {OUT.relative_to(ROOT).as_posix()}/")


if __name__ == "__main__":
    main()
