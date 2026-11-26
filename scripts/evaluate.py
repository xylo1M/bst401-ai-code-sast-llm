import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
def load(p):
    with p.open(newline="", encoding="utf-8-sig") as f: return list(csv.DictReader(f))

lp, fp = ROOT/"data/manual_labels.csv", ROOT/"results/processed/findings.csv"
if not lp.exists() or not fp.exists(): raise SystemExit("Etiket ve normalize edilmiş bulgu dosyaları gerekli.")
labels = load(lp); findings = load(fp)
truth = {}
for r in labels:
    v = r["vulnerable"].strip().lower()
    if v not in {"yes","no","1","0","true","false","var","yok"}:
        raise SystemExit(f"Geçersiz etiket: {r['sample_id']}={v}")
    truth[r["sample_id"].strip()] = v in {"yes","1","true","var"}
pred = {"Bandit":set(), "Semgrep":set()}
for r in findings:
    if r["tool"] in pred and r["sample_id"] in truth: pred[r["tool"]].add(r["sample_id"])
out=[]
for tool, detected in pred.items():
    tp=sum(truth[s] and s in detected for s in truth)
    fp=sum((not truth[s]) and s in detected for s in truth)
    fn=sum(truth[s] and s not in detected for s in truth)
    tn=sum((not truth[s]) and s not in detected for s in truth)
    p=tp/(tp+fp) if tp+fp else 0
    r=tp/(tp+fn) if tp+fn else 0
    f=2*p*r/(p+r) if p+r else 0
    out.append({"tool":tool,"TP":tp,"FP":fp,"FN":fn,"TN":tn,
      "precision":round(p,4),"recall":round(r,4),"F1":round(f,4),"n_samples":len(truth)})
dest=ROOT/"results/processed/metrics.csv"
with dest.open("w",newline="",encoding="utf-8-sig") as f:
    w=csv.DictWriter(f,fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
for x in out: print(x)
print("Kaydedildi:",dest)
