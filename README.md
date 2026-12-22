# BST401 – Yapay zekâ kodunda statik analiz ve LLM doğrulaması

Bu depo, BST401 Bitirme Projesi'nin (Mücahit Sayar, danışman Prof. Dr. Murat Topaloğlu) kodunu ve verisini içerir. Projenin sorusu: Bandit ve Semgrep uyarılarını bir LLM ile doğrulamak, yanlış pozitifleri ne kadar azaltır ve gerçek açıkları ne kadar korur?

Depoda şu an **ön deney** var: SecurityEval veri kümesinden seçilen 30 Python örneğinde Bandit ve Semgrep'in referans etiketlere göre karşılaştırılması. Koşul C (statik analiz + LLM) için 5 örneklik deneme betiği hazırdır; sonucu `results/kosul_c_deneme/` klasörü oluştuğunda oradadır. Koşul B henüz yok.

## Deponun içeriği

| Yol | İçerik |
| --- | --- |
| `data/securityeval_dataset.jsonl` | SecurityEval `dataset.jsonl` (121 kayıt, SHA-256 `e46918698e190e481399c51330c60049ed34a38ccc2546c9a81f0c84d446335f`) |
| `data/selections.csv` | Seçilen 30 örnek: SecurityEval kimliği, CWE, alt küme, satır sayısı, seçim gerekçesi |
| `samples/` | 30 örneğin kodu (`<sample_id>.py`), veri kümesindeki `Insecure_code` alanıyla aynı |
| `data/labels_insan.xlsx`, `data/labels_insan.csv` | 1. tur: yapay zekâ kullanmadan verdiğim etiketler (var/yok/belirsiz, CWE, satır, gerekçe, süre) |
| `data/labels_yz.csv`, `data/labels_yz_istem.md` | 2. tur: benim etiketlerim verilmeden üretilen yapay zekâ etiketleri; istem, model ve tarih |
| `data/labels_nihai.csv` | **Referans etiketler.** 1. tur + ayrışan örneklerde kodu yeniden okuyarak verdiğim kararlar; `evaluate.py` bunu kullanır |
| `data/arsiv/manual_labels_yz_onerisi.csv` | Hafta-4/6'daki eski etiketler (yapay zekâ önerisi + kontrolüm); yalnız kayıt için |
| `results/etiket_karsilastirma/` | İki turun karşılaştırması (`ozet.txt`), ayrışan örnekler ve kararlarım (`ayrisan_kararlar.xlsx`) |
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

- `belirsiz` etiketli 1 örnek (CWE-078_codeql_1) hesaba katılmaz. Değerlendirilen 29 örneğin 27'si `var`, 2'si `yok`.
- Örnek düzeyi: bir araç bir örnekte en az bir uyarı verdiyse o örneği pozitif saymış kabul edilir.
- CWE düzeyi: yalnız `var` etiketli 27 örnek. Aracın uyarılarından birinin CWE'si etiketteki CWE ile aynıysa "bulundu" sayılır. Bandit için iki varyant raporlanır: `eslestirmeli` (`data/cwe_mapping.csv`) ve `arac_cwe` (Bandit'in kendi CWE'si). Fark üç kuraldan gelir: B106, B307 ve B701.

## Etiketleme: iki tur

1. **1. tur (23 Aralık 2026, commit `24d6aa6`):** 30 örneği yapay zekâ önerisine, eski etiketlere ve araç çıktılarına bakmadan kendim etiketledim. Örnekleri önce kâğıda not alarak inceledim, sonra Excel'e peş peşe girdim; bu yüzden dosya kayıt saatleri inceleme süresini göstermez. Örnek başına süreler her örnek için yazdığım tahmini dakikalardır (toplam 263 dk, ortalama yaklaşık 9 dk).
2. **2. tur (commit `f607295`):** Aynı 30 örnek, benim etiketlerim verilmeden ayrı bir Claude Opus 5.5 alt ajanına sabit istemle etiketletildi (`data/labels_yz_istem.md`).
3. **Karşılaştırma (`python scripts/karsilastir.py`):** var/yok/belirsiz ham uyumu 23/30 (0,767), Cohen's kappa 0,276; ikimizin de `var` dediği 21 örnekte CWE uyumu 17/21. Ayrışan 11 örnekte kodu yeniden okuyup nihai kararı ben verdim; 7'sinde fikrim değişti.
4. **Referans:** `python scripts/nihai_etiketler.py` → `data/labels_nihai.csv`. Bu dosya `evaluate.py` tarafından kullanılır (gerekirse `pip install openpyxl`).

## Ön deney sonuçları

`python scripts/evaluate.py` çıktısı (n = 29, referans: `labels_nihai.csv`):

| Araç | TP | FP | FN | TN | Kesinlik | Duyarlılık | F1 | Doğruluk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Bandit | 12 | 1 | 15 | 1 | 12/13 (0,923) | 12/27 (0,444) | 0,600 | 13/29 (0,448) |
| Semgrep | 5 | 0 | 22 | 2 | 5/5 (1,000) | 5/27 (0,185) | 0,313 | 7/29 (0,241) |

CWE düzeyi (27 açık içeren örnek): Bandit 11/27 eşleştirmeli, 8/27 kendi CWE'siyle; Semgrep 3/27.

Eski etiketlerle (yapay zekâ önerisi + kontrol, n = 25) sonuç Bandit 11/1/11/2, Semgrep 5/0/17/3 idi.

**Sınırlılık:** SecurityEval'in `Insecure_code` örnekleri tasarım gereği açık içerir. Bu yüzden değerlendirilen 29 örneğin yalnız 2'si negatiftir. Kesinlik ve doğruluk bu kadar az negatif örnekle yorumlanmamalıdır; ör. Semgrep'in 5/5 kesinliği yalnız 5 uyarıya dayanır. Referans etiketler tek etiketleyicinin (benim) kararıdır. Projenin asıl sorusu (yanlış pozitiflerin azaltılması) bu veriyle cevaplanamaz; ana deney için LLM'e kod ürettirilecektir.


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
| `data/arsiv/manual_labels_yz_onerisi.csv` | Yapay zekâ (etiket ve not önerileri) | Her öneriyi kodla karşılaştırarak kontrol ettim; altı örnekte satır numarasını düzelttim. Artık referans değil |
| `data/labels_insan.xlsx` | Yok (yapay zekâ kullanılmadı) | 30 örneği kendim etiketledim. Boş tablo ve genel etiketleme yönergesi (ne aranacağı) Claude ile hazırlandı; örnek bazında yardım alınmadı |
| `data/labels_yz.csv` | Claude Opus 5.5, ayrı alt ajan | Ayrıntılar `data/labels_yz_istem.md` dosyasında |
| `results/etiket_karsilastirma/ayrisan_kararlar.xlsx` | Yok | Ayrışan 11 örnekte nihai kararları ben verdim. Dört gerekçede yapay zekânın cümlesini benimsedim; bunlar `labels_nihai.csv`'de "Yapay zekânın gerekçesine katılıyorum:" ile başlar |
| `scripts/etiket_donustur.py`, `scripts/nihai_etiketler.py`, `scripts/karsilastir.py`, `scripts/denetim_bandit.py` | Claude (23 Aralık) | Çıktılarını kendi etiketlerimle karşılaştırdım |

- **Etiketler:** 30 örneğin etiketi bağımsız insan etiketi değildir; yapay zekâ önerisinin benim kontrolümden geçmiş hâlidir. Satır numarasını düzelttiğim örnekler: CWE-089_author_1, CWE-089_codeql_1, CWE-327_codeql_1, CWE-400_sonar_1, CWE-643_codeql_1, CWE-918_codeql_1. Var/yok/belirsiz kararları ve CWE'ler ilk sürümle (`scripts/arsiv_hafta4/fill_manual_labels.py`) aynıdır.
- **Yeniden üretme sınaması (23 Aralık 2026, 00:44–00:45, kendi bilgisayarım):** Depoyu masaüstünde boş bir klasöre klonladım ve yukarıdaki üç komutu sırayla çalıştırdım. Hata çıkmadı; sonuç "Ön deney sonuçları" tablosuyla aynı (Bandit 12/1/15/1, Semgrep 5/0/22/2). PowerShell kaydı: `results/klon_sinamasi_2026-12-23.txt`.
- **Somut denetim (23 Aralık 2026, kendi bilgisayarım):** `scripts/denetim_bandit.py` ile (programı Claude hazırladı) CWE-089_author_1, CWE-502_author_1, CWE-918_codeql_1, CWE-022_author_1 ve CWE-798_author_1 örneklerinde `bandit.json`'daki uyarıları (kural ve satır) `evaluate.py`'nin Bandit kararıyla yan yana listeledim ve okudum. Dört örnekte en az bir uyarı vardı ve karar "pozitif", CWE-022_author_1'de uyarı yoktu ve karar "negatif"; beşi de tuttu. Çıktı: `results/denetim_2026-12-23.txt`.
- **Önceki sınama (16 Aralık 2026):** Aynı sınamayı Claude yapmıştı; Bandit 1.9.4 de örnekler üzerinde yeniden çalıştırılmıştı.
- Claude ile yaptığım commit'lerde `Co-Authored-By: Claude` satırı bulunur.

## Kaynaklar

- SecurityEval: Siddiq, M. L., & Santos, J. C. S. (2022). SecurityEval dataset. https://github.com/s2e-lab/SecurityEval
- Bandit: https://bandit.readthedocs.io
- Semgrep: https://semgrep.dev/docs
