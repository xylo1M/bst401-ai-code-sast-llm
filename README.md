# BST401 – Yapay zekâ kodunda statik analiz ve LLM doğrulaması

Bu depo, BST401 Bitirme Projesi'nin (Mücahit Sayar, danışman Prof. Dr. Murat Topaloğlu) kodunu ve verisini içerir. Projenin sorusu: Bandit ve Semgrep uyarılarını bir LLM ile doğrulamak, yanlış pozitifleri ne kadar azaltır ve gerçek açıkları ne kadar korur?

Depoda şu an **ön deney** var: SecurityEval veri kümesinden seçilen 30 Python örneğinde Bandit ve Semgrep'in elle verilen etiketlere göre karşılaştırılması. LLM adımı (Koşul B ve C) henüz yok.

## Deponun içeriği

| Yol | İçerik |
| --- | --- |
| `data/securityeval_dataset.jsonl` | SecurityEval `dataset.jsonl` (121 kayıt, SHA-256 `e46918698e190e481399c51330c60049ed34a38ccc2546c9a81f0c84d446335f`) |
| `data/selections.csv` | Seçilen 30 örnek: SecurityEval kimliği, CWE, alt küme, satır sayısı, seçim gerekçesi |
| `samples/` | 30 örneğin kodu (`<sample_id>.py`), veri kümesindeki `Insecure_code` alanıyla aynı |
| `data/manual_labels.csv` | Elle verilen etiketler: `acik` (var/yok/belirsiz), CWE, satır, belirsizlik nedeni, not |
| `data/cwe_mapping.csv` | Bandit kurallarının CWE eşleştirmesi (aracın CWE'si ve projede kullanılan CWE) |
| `results/raw/` | Bandit ve Semgrep'in ham JSON çıktıları (değiştirilmedi) |
| `results/processed/` | Ortak şemadaki bulgular ve bütün metrikler (betiklerin çıktısı) |
| `scripts/` | `select_samples.py`, `normalize.py`, `evaluate.py` |
| `scripts/arsiv_hafta4/` | Hafta-4 sonuç tablosunu ilk üreten betikler; artık kullanılmıyor, yalnız kayıt için |

## Ortam

- Python 3.14.0 (Windows, PowerShell)
- Bandit 1.9.4, Semgrep 1.187.0 (`requirements.txt`)
- Semgrep kural seti: `p/python`

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
bandit --version
semgrep --version
```

## Sonuçları yeniden üretme

Komutları depo kök klasöründe sırayla çalıştırın.

```powershell
# 1. Örneklerin veri kümesiyle aynı olduğunu kontrol et
python scripts/select_samples.py --check

# 2. (İsteğe bağlı) Taramaları yeniden çalıştır. Bandit bulgu bulduğunda çıkış kodu 1 döner; bu normaldir.
bandit -r samples -f json -o results/raw/bandit.json
semgrep scan --config p/python --json --output results/raw/semgrep.json samples

# 3. Ham çıktıları ortak şemaya dönüştür
python scripts/normalize.py

# 4. Metrikleri hesapla
python scripts/evaluate.py
```

Depodaki ham çıktılar 26 Kasım 2026'da üretildi; o tarihte örnekler `data/samples/` klasöründeydi, bu yüzden JSON içindeki dosya yolları `data\samples\...` biçimindedir. Betikler yalnız dosya adını kullandığı için sonuç değişmez. Bandit çıktısı 5 Aralık 2026'da aynı sürümle `samples/` üzerinde yeniden üretildi ve 18 bulgunun tamamı aynı çıktı. Semgrep `p/python` kural setini her çalıştırmada sunucudan indirir; kural seti zamanla güncellendiği için yeniden çalıştırmada sonuç farklı olabilir. Bu nedenle Semgrep'in 26 Kasım çıktısı korunmuştur.

`samples/` içindeki dosyalar Windows'ta yazıldığı için CRLF satır sonlarına sahiptir; `.gitattributes` bunların değiştirilmeden saklanmasını sağlar.

## Değerlendirme kuralları

- `belirsiz` etiketli 5 örnek hesaba katılmaz. Değerlendirilen 25 örneğin 22'si `var`, 3'ü `yok`.
- Örnek düzeyi: bir araç bir örnekte en az bir uyarı verdiyse o örneği pozitif saymış kabul edilir.
- CWE düzeyi: yalnız `var` etiketli 22 örnek. Aracın uyarılarından birinin CWE'si etiketteki CWE ile aynıysa "bulundu" sayılır. Bandit için iki varyant raporlanır: `eslestirmeli` (`data/cwe_mapping.csv`) ve `arac_cwe` (Bandit'in kendi CWE'si). Fark üç kuraldan gelir: B106, B307 ve B701.

## Ön deney sonuçları

`python scripts/evaluate.py` çıktısı (n = 25):

| Araç | TP | FP | FN | TN | Kesinlik | Duyarlılık | F1 | Doğruluk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Bandit | 11 | 1 | 11 | 2 | 11/12 (0,917) | 11/22 (0,500) | 0,647 | 13/25 (0,520) |
| Semgrep | 5 | 0 | 17 | 3 | 5/5 (1,000) | 5/22 (0,227) | 0,370 | 8/25 (0,320) |

CWE düzeyi (22 açık içeren örnek): Bandit 10/22 eşleştirmeli, 8/22 kendi CWE'siyle; Semgrep 5/22.

**Sınırlılık:** SecurityEval'in `Insecure_code` örnekleri tasarım gereği açık içerir. Bu yüzden değerlendirilen 25 örneğin yalnız 3'ü negatiftir. Kesinlik ve doğruluk bu kadar az negatif örnekle yorumlanmamalıdır; ör. Semgrep'in 5/5 kesinliği yalnız 5 uyarıya dayanır. Projenin asıl sorusu (yanlış pozitiflerin azaltılması) bu veriyle cevaplanamaz; ana deney için LLM'e kod ürettirilecektir.



## Kaynaklar

- SecurityEval: Siddiq, M. L., & Santos, J. C. S. (2022). SecurityEval dataset. https://github.com/s2e-lab/SecurityEval
- Bandit: https://bandit.readthedocs.io
- Semgrep: https://semgrep.dev/docs
