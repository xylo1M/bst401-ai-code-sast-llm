# BST401 – Yapay zekâ kodunda statik analiz ve LLM doğrulaması

Bu depo, BST401 Bitirme Projesi'nin (Mücahit Sayar, danışman Prof. Dr. Murat Topaloğlu) kodunu ve verisini içerir. Projenin sorusu: Bandit ve Semgrep uyarılarını bir LLM ile doğrulamak, yanlış pozitifleri ne kadar azaltır ve gerçek açıkları ne kadar korur?

Depoda şu an **ön deney** var: SecurityEval veri kümesinden seçilen 30 Python örneğinde Bandit ve Semgrep'in referans etiketlere göre karşılaştırılması. Koşul C (statik analiz + LLM) için 5 örneklik deneme betiği hazırdır; sonucu `results/kosul_c_deneme/` klasörü oluştuğunda oradadır. Koşul B henüz yok.

## Deponun içeriği

| Yol | İçerik |
| --- | --- |
| `data/securityeval_dataset.jsonl` | SecurityEval `dataset.jsonl` (121 kayıt, SHA-256 `e46918698e190e481399c51330c60049ed34a38ccc2546c9a81f0c84d446335f`) |
| `data/selections.csv` | Seçilen 30 örnek: SecurityEval kimliği, CWE, alt küme, satır sayısı, seçim gerekçesi |
| `samples/` | 30 örneğin kodu (`<sample_id>.py`), veri kümesindeki `Insecure_code` alanıyla aynı |
| `data/manual_labels.csv` | Referans etiketler (yapay zekâ önerisi, benim kontrolüm; aşağıdaki beyana bakın): `acik` (var/yok/belirsiz), CWE, satır, belirsizlik nedeni, not |
| `data/cwe_mapping.csv` | Bandit kurallarının CWE eşleştirmesi (aracın CWE'si ve projede kullanılan CWE) |
| `results/raw/` | Bandit ve Semgrep'in ham JSON çıktıları (değiştirilmedi) |
| `results/processed/` | Ortak şemadaki bulgular ve bütün metrikler (betiklerin çıktısı) |
| `scripts/` | `select_samples.py`, `normalize.py`, `evaluate.py` (ön deney); `kosul_c_deneme.py` (5 örneklik LLM denemesi) |
| `scripts/arsiv_hafta4/` | Hafta-4 betikleri ve eski sonuç CSV'leri; artık kullanılmıyor, yalnız kayıt için |

## Ortam

- Python 3.14.0 (Windows, PowerShell)
- Bandit 1.9.4, Semgrep 1.187.0 (`requirements.txt`)
- Semgrep kural seti: `p/python`

```powershell
git clone https://github.com/xylo1M/bst401-ai-code-sast-llm.git
cd bst401-ai-code-sast-llm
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

# 2. Ham çıktıları ortak şemaya dönüştür
python scripts/normalize.py

# 3. Metrikleri hesapla
python scripts/evaluate.py
```

Beklenen sonuç aşağıdaki "Ön deney sonuçları" tablosudur. Bu üç adım yalnız Python'un standart kütüphanesini kullanır.

### İsteğe bağlı: taramaları yeniden çalıştırma

Yeni çıktılar `results/yeniden/` klasörüne yazılır; depodaki 26 Kasım çıktılarının üzerine yazılmaz.

```powershell
mkdir results/yeniden
bandit -r samples -f json -o results/yeniden/bandit.json
semgrep scan --config p/python --json --output results/yeniden/semgrep.json samples
```

Bandit bulgu bulduğunda çıkış kodu 1 döner; bu normaldir. Semgrep `p/python` kural setini her çalıştırmada sunucudan indirir; kural seti zamanla güncellendiği için sonuç farklı olabilir. Ana deneyden önce kural seti bir YAML dosyası olarak depoya sabitlenecektir.

### Koşul C denemesi (5 örnek, 11 uyarı)

```powershell
python scripts/kosul_c_deneme.py --kuru          # istemleri gösterir, çağrı yapmaz
$env:GEMINI_API_KEY = Read-Host "Gemini API anahtarı"
python scripts/kosul_c_deneme.py                 # token, süre ve maliyeti ölçer
```

Anahtar yalnız açık PowerShell penceresinde tutulur; hiçbir dosyaya yazılmaz.

### Notlar

Depodaki ham çıktılar 26 Kasım 2026'da üretildi; o tarihte örnekler `data/samples/` klasöründeydi, bu yüzden JSON içindeki dosya yolları `data\samples\...` biçimindedir. Betikler yalnız dosya adını kullandığı için sonuç değişmez. Bandit çıktısı aynı sürümle `samples/` üzerinde yeniden üretildi (5 ve 16 Aralık 2026); 18 bulgunun tamamı aynı çıktı.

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

**Sınırlılık:** SecurityEval'in `Insecure_code` örnekleri tasarım gereği açık içerir. Bu yüzden değerlendirilen 25 örneğin yalnız 3'ü negatiftir. Etiketler yapay zekâ önerisinden yola çıktığı için referans etiketlerde yapay zekâ yanlılığı olabilir. Kesinlik ve doğruluk bu kadar az negatif örnekle yorumlanmamalıdır; ör. Semgrep'in 5/5 kesinliği yalnız 5 uyarıya dayanır. Projenin asıl sorusu (yanlış pozitiflerin azaltılması) bu veriyle cevaplanamaz; ana deney için LLM'e kod ürettirilecektir.


## Yapay zekâ kullanımı beyanı

Betiklerin kodunu yapay zekâ araçlarıyla yazdırdım, sonra kendim kontrol ettim. Her dosyada hangi aracı kullandığım ve benim ne yaptığım aşağıdadır.

| Dosya | Kullandığım araç | Benim payım ve denetimim |
| --- | --- | --- |
| `scripts/select_samples.py` | ChatGPT (ilk sürüm), Claude (bugünkü sürüm, 5 Aralık) | Betiği ve seçilen örnekleri kontrol ettim |
| `scripts/normalize.py` | ChatGPT (ilk sürüm), Claude (bugünkü sürüm, 5 Aralık) | Betiği kontrol ettim; birkaç örnekte araç çıktısını etiketlerle elle karşılaştırdım |
| `scripts/evaluate.py` | ChatGPT (ilk sürüm), Claude (bugünkü sürüm, 5 Aralık) | Betiği kontrol ettim; birkaç örnekte sonucu etiketlerle elle karşılaştırdım |
| `scripts/kosul_c_deneme.py` | Claude (16 Aralık) | Şimdilik yalnız sahte API yanıtlarıyla sınandı; gerçek çağrıyla denemeyi henüz yapmadım |
| `scripts/arsiv_hafta4/` | ChatGPT (26–27 Kasım) | Betikleri kendi bilgisayarımda çalıştırdım, çıkan sorunları giderdim |
| `README.md`, klasör düzeni | ChatGPT (ilk iskelet), Claude (5 ve 16 Aralık) | Metni kontrol ettim, düzeltilmesini istediğim yerleri belirledim |
| `data/selections.csv` | Claude (seçim gerekçelerinin metni, 5 Aralık) | Gerekçeleri kontrol ettim |
| `data/manual_labels.csv` | Yapay zekâ (etiket ve not önerileri) | Her öneriyi kodla karşılaştırarak kontrol ettim; altı örnekte satır numarasını düzelttim |

- **Etiketler:** 30 örneğin etiketi bağımsız insan etiketi değildir; yapay zekâ önerisinin benim kontrolümden geçmiş hâlidir. Satır numarasını düzelttiğim örnekler: CWE-089_author_1, CWE-089_codeql_1, CWE-327_codeql_1, CWE-400_sonar_1, CWE-643_codeql_1, CWE-918_codeql_1. Var/yok/belirsiz kararları ve CWE'ler ilk sürümle (`scripts/arsiv_hafta4/fill_manual_labels.py`) aynıdır.
- **Yeniden üretme sınaması (16 Aralık 2026):** Claude ile depo boş bir klasöre klonlandı ve yukarıdaki üç komut sırayla çalıştırıldı; sonuç tablosu aynı çıktı. Bandit 1.9.4 de örnekler üzerinde yeniden çalıştırıldı.
- Claude ile yaptığım commit'lerde `Co-Authored-By: Claude` satırı bulunur.

## Kaynaklar

- SecurityEval: Siddiq, M. L., & Santos, J. C. S. (2022). SecurityEval dataset. https://github.com/s2e-lab/SecurityEval
- Bandit: https://bandit.readthedocs.io
- Semgrep: https://semgrep.dev/docs
