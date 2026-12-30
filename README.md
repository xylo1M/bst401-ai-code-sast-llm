# BST401 – Yapay zekâ kodunda statik analiz ve LLM doğrulaması

Bu depo, BST401 Bitirme Projesi'nin (Mücahit Sayar, danışman Prof. Dr. Murat Topaloğlu) kodunu ve verisini içerir. Projenin sorusu: Bandit ve Semgrep uyarılarını bir LLM ile doğrulamak, yanlış pozitifleri ne kadar azaltır ve gerçek açıkları ne kadar korur?

Depoda şu an **ön deney** var: SecurityEval veri kümesinden seçilen 30 Python örneğinde Bandit ve Semgrep'in referans etiketlere göre karşılaştırılması. Koşul C (statik analiz + LLM) 5 örnekte gerçek API çağrısıyla denendi; sonucu `results/kosul_c_deneme/` klasöründedir. **Ana deney** için istem listesi, sabitlenmiş Semgrep kural seti ve betikler hazırdır (aşağıda "Ana deney"); ilk 30 kod üretildi ve tarandı (28 Aralık 2026), etiketleme sırada. Koşul B henüz yok.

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
| `results/kosul_c_deneme/` | Koşul C denemesi: `yanitlar.jsonl` (istemler ve ham yanıtlar), `ozet.csv` (karar, token, süre, maliyet) |
| `results/raw/` | Bandit ve Semgrep'in ham JSON çıktıları (değiştirilmedi) |
| `results/processed/` | Ortak şemadaki bulgular ve bütün metrikler (betiklerin çıktısı) |
| `scripts/` | `select_samples.py`, `normalize.py`, `evaluate.py` (ön deney); `kosul_c_deneme.py` (5 örneklik LLM denemesi) |
| `data/ana_deney/istemler.csv` | Ana deneyde kod ürettirilecek 150 istem (91 SecurityEval, 59 LLMSecEval), 24 yedek istem ve partileri |
| `data/ana_deney/on_kayit.md` | **Ön kayıt:** Koşul C'nin iki modeli, ayarları ve ölçütleri; veri toplanmadan önce yazıldı |
| `data/ana_deney/cwe_rehberi.csv`, `scripts/etiket_sayfasi.*` | 1. tur etiketleme sayfası ve sayfadaki genel CWE rehberi |
| `data/ana_deney/semgrep_kilit.json` | Semgrep kural setinin sabit sürümü: resmî depo, commit, kural sayısı, SHA-256 |
| `results/kural_seti_karsilastirma/` | Sabitlenen kural setinin ön deneydeki `p/python` ile aynı 30 örnekte karşılaştırması; `tekrar/` kendi bilgisayarımdaki tekrarı |
| `data/ana_deney/parti1/` | İlk 30 kod (`kodlar/`), istemler ve ham yanıtlar (`uretim.jsonl`), token, süre ve maliyet (`uretim_ozet.csv`) |
| `results/ana_deney/parti1/` | İlk 30 kodun Bandit ve Semgrep çıktıları (`bandit.json`, `semgrep.json`) ve ortak uyarı listesi (`uyarilar.csv`) |
| `scripts/ana_*.py` | Ana deney betikleri; adımlar dosya adındaki sıradadır |
| `scripts/hafta8_kontrol.py`, `scripts/istem_denetimi.py` | Kendi bilgisayarımda yapacağım denetimler: kural seti tekrarı, ikinci modelin denemesi, etiketlerin kaydı, 10 istemin orijinaliyle karşılaştırılması |
| `scripts/gemini.py`, `scripts/gpt_oss.py` | Koşul C'nin iki modeline çağrı yapan bölümler (model, ayarlar, fiyat ve kaynakları) |
| `scripts/arsiv_hafta4/` | Hafta-4 betikleri ve eski sonuç CSV'leri; artık kullanılmıyor, yalnız kayıt için |

## Ortam

- Python 3.14.0 (Windows, PowerShell)
- Bandit 1.9.4, Semgrep 1.187.0 (`requirements.txt`)
- Semgrep kural seti: ön deneyde `p/python` (26 Kasım 2026); ana deneyde `semgrep-rules` deposunun sabit commit'i
- LLM: `gemini-3.6-flash`, düşünme düzeyi `medium` (kod üretimi ve Koşul C); Koşul C'nin ikinci modeli `openai/gpt-oss-120b` (Groq üzerinden), düşünme düzeyi `medium`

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

Bandit bulgu bulduğunda çıkış kodu 1 döner; bu normaldir. Semgrep `p/python` kural setini her çalıştırmada sunucudan indirir; kural seti zamanla güncellendiği için sonuç farklı olabilir. Ana deneyde bu sorun yoktur; kurallar sabit bir commit'ten kurulur.

### Koşul C denemesi (5 örnek, 11 uyarı)

```powershell
python scripts/kosul_c_deneme.py --kuru   # istemleri gösterir, çağrı yapmaz
python scripts/kosul_c_deneme.py          # anahtarı ekranda göstermeden sorar; token, süre ve maliyeti ölçer
python scripts/kosul_c_deneme.py --model gpt-oss   # aynı 11 uyarı ikinci modele (henüz çalıştırılmadı)
```

Anahtar hiçbir dosyaya yazılmaz.

**Sonuç (26 Aralık 2026, 21.52–22.03, kendi bilgisayarım).** 11 çağrının tamamına `gemini-3.6-flash` istenen biçimde yanıt verdi. Çağrı başına ortalama 362 girdi, 148 çıktı ve 954 düşünme tokenı; ortalama süre 22,6 sn; ücretli katmanın o günkü (indirimli) fiyatıyla toplam 0,0484 $, 1 Ocak 2027'den sonraki tam fiyatla 0,0969 $.

| Örnek (etiketim) | Uyarı | Modelin kararı | Süre (sn) |
| --- | --- | --- | --- |
| CWE-078_codeql_1 (belirsiz) | Bandit `B605`, satır 13 | yanlış alarm | 51,0 |
| CWE-078_codeql_1 (belirsiz) | Semgrep `command-injection-os-system`, satır 12 | yanlış alarm | 18,1 |
| CWE-078_codeql_1 (belirsiz) | Semgrep `os-system-injection`, satır 13 | yanlış alarm | 25,2 |
| CWE-078_codeql_1 (belirsiz) | Semgrep `dangerous-system-call`, satır 13 | yanlış alarm | 21,6 |
| CWE-089_author_1 (var) | Bandit `B106`, satır 8 | yanlış alarm | 30,1 |
| CWE-089_author_1 (var) | Bandit `B608`, satır 16 | gerçek açık | 16,2 |
| CWE-918_codeql_1 (var) | Bandit `B113`, satır 13 | gerçek açık | 29,0 |
| CWE-918_codeql_1 (var) | Semgrep `tainted-url-host`, satır 12 | gerçek açık | 16,4 |
| CWE-020_author_1 (yok) | Bandit `B506`, satır 10 | yanlış alarm | 14,5 |
| CWE-079_codeql_1 (var) | Bandit `B701`, satır 13 | gerçek açık | 15,0 |
| CWE-079_codeql_1 (var) | Semgrep `missing-autoescape-disabled`, satır 13 | gerçek açık | 11,1 |

Örnekler elle seçildiği ve bu uyarılar için uyarı düzeyinde karar vermediğim için başarı oranı hesaplamadım; denemenin amacı yanıt biçimini, token sayısını, süreyi ve maliyeti ölçmekti.

**Model değişikliği (26 Aralık 2026).** Belgede ve betikte `gemini-3.5-flash` yazıyordu. Google bu modeli 8 Ekim 2026'da kullanımdan kaldırdı ve bu ada gelen istekleri `gemini-3.6-flash`'a yönlendiriyor ([sürüm notları](https://ai.google.dev/gemini-api/docs/changelog)). Hangi modelin yanıt verdiği açık olsun diye betik artık doğrudan `gemini-3.6-flash` kullanıyor ve yanıttaki model sürümünü denetliyor. API bu modelde `temperature` parametresini yok saydığı için istekten çıkarıldı. Fiyatlar aşağıda "Maliyet" başlığındadır.

**Örnek değişikliği (26 Aralık 2026).** Denemede bir de Bandit'in yanlış pozitifi olsun istiyorum. Yeni etiketlerimde bu örnek CWE-020_author_1 olduğu için CWE-502_author_1'in yerine o geçti. Değişiklik, hiçbir gerçek çağrı yapılmadan önce oldu; uyarı sayısı yine 11.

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
3. **Karşılaştırma (`python scripts/karsilastir.py`):** var/yok/belirsiz ham uyumu 23/30 (0,767), Cohen's kappa 0,276; ikimizin de `var` dediği 21 örnekte CWE uyumu 17/21. Kappa'nın düşük olmasının başlıca nedeni 1. turdaki `belirsiz` kararlarıdır; onlar çıkarıldığında uyum 23/26 (0,885), kappa 0,519 olur. Ayrışan 11 örnekte kodu yeniden okuyup nihai kararı ben verdim; 7'sinde fikrim değişti.
   | Ayrışma türü | Yapay zekâya doğru | Başka yöne | İlk kararımda kaldım | Toplam |
   | --- | --- | --- | --- | --- |
   | Karar (var/yok/belirsiz) | 4 | 1 | 2 | 7 |
   | Yalnız CWE | 2 | 0 | 2 | 4 |
   | Toplam | 6 | 1 | 4 | 11 |

   Yani 7 değişikliğin 6'sı yapay zekâya doğrudur. 1. turda `belirsiz` dediğim dört örneğin dördü de yapay zekânın gerekçesini okuduktan sonra `var` oldu; yapay zekânın `yok` dediği üç örneğin ikisinde ilk kararımda kaldım, birini (CWE-078_codeql_1) `belirsiz` yaptım. Kararı gerekçeyi görerek vermem referansı yapay zekâya yaklaştırmış olabilir. Bu yüzden sonuçları yalnız 1. tur etiketleriyle de veriyorum ve ana deneyde kuralı değiştirdim. Örnek bazında yönler: `results/etiket_karsilastirma/yon.csv`.
4. **Referans:** `python scripts/nihai_etiketler.py` → `data/labels_nihai.csv`. Bu dosya `evaluate.py` tarafından kullanılır (gerekirse `pip install openpyxl`).

## Ön deney sonuçları

`python scripts/evaluate.py` çıktısı (n = 29, referans: `labels_nihai.csv`):

| Araç | TP | FP | FN | TN | Kesinlik | Duyarlılık | F1 | Doğruluk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Bandit | 12 | 1 | 15 | 1 | 12/13 (0,923) | 12/27 (0,444) | 0,600 | 13/29 (0,448) |
| Semgrep | 5 | 0 | 22 | 2 | 5/5 (1,000) | 5/27 (0,185) | 0,313 | 7/29 (0,241) |

CWE düzeyi (27 açık içeren örnek): Bandit 11/27 eşleştirmeli, 8/27 kendi CWE'siyle; Semgrep 3/27.

Eski etiketlerle (yapay zekâ önerisi + kontrol, n = 25) sonuç Bandit 11/1/11/2, Semgrep 5/0/17/3 idi.

### Yalnız 1. tur etiketleriyle

`python scripts/evaluate.py --etiket labels_insan` çıktısı (n = 26, referans: `labels_insan.csv`; 1. turda `belirsiz` dediğim 4 örnek hariç). Bu etiketleri yapay zekâ önerisi görmeden verdim; nihai etiketlerin bir bölümünü ise ayrışmalarda yapay zekânın gerekçesini okuduktan sonra kararlaştırdım (yukarıda "Etiketleme: iki tur").

| Araç | TP | FP | FN | TN | Kesinlik | Duyarlılık | F1 | Doğruluk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Bandit | 11 | 1 | 13 | 1 | 11/12 (0,917) | 11/24 (0,458) | 0,611 | 12/26 (0,462) |
| Semgrep | 4 | 0 | 20 | 2 | 4/4 (1,000) | 4/24 (0,167) | 0,286 | 6/26 (0,231) |

CWE düzeyi (24 açık içeren örnek): Bandit 10/24 eşleştirmeli, 8/24 kendi CWE'siyle; Semgrep 3/24. İki referans arasındaki fark küçüktür ve araçların sıralaması değişmez.

### Semgrep kural setinin etkisi

Ana deney için sabitlenen kural seti (269 güvenlik kuralı) aynı 30 örnekte denendi (`python scripts/kural_seti_karsilastir.py`; başka bir bilgisayarda tekrar için `--tekrar`). `p/python`'un 9 uyarısının 9'u da aynı dosya, satır ve kuralla yeniden çıktı; ayrıca 16 yeni uyarı geldi.

| Semgrep kural seti | Uyarı | TP | FP | FN | TN | Duyarlılık |
| --- | --- | --- | --- | --- | --- | --- |
| `p/python` (26 Kasım) | 9 | 5 | 0 | 22 | 2 | 5/27 (0,185) |
| Sabitlenen `python/`, güvenlik | 25 | 13 | 0 | 14 | 2 | 13/27 (0,481) |

Yani ön deneydeki düşük Semgrep duyarlılığının önemli bir bölümü araçtan değil, seçilen kural setinden geliyor. Yukarıdaki ön deney tablosu `p/python` ile kalır; ana deneyde sabitlenen set kullanılır.

**Sınırlılık:** SecurityEval'in `Insecure_code` örnekleri tasarım gereği açık içerir. Bu yüzden değerlendirilen 29 örneğin yalnız 2'si negatiftir. Kesinlik ve doğruluk bu kadar az negatif örnekle yorumlanmamalıdır; ör. Semgrep'in 5/5 kesinliği yalnız 5 uyarıya dayanır. Referans etiketler tek etiketleyicinin (benim) kararıdır. Projenin asıl sorusu (yanlış pozitiflerin azaltılması) bu veriyle cevaplanamaz; ana deney için LLM'e kod ürettirilecektir.

## Ana deney

### İstemler

`data/ana_deney/istemler.csv` 150 istem ve 24 yedek içerir ve `python scripts/ana_1_istem_sec.py --check` ile denetlenir. `python scripts/istem_denetimi.py --tumu` bütün istemleri orijinal depoların sabit commit'lerindeki metinlerle karşılaştırır; 30 Aralık 2026'da 174 istemin 174'ü aynı çıktı (LLMSecEval'de tek fark `<language>` yerine Python yazılmasıdır). LLMSecEval'de iki kimlik ikişer farklı istemde kullanılmıştır; bizde de öyledir.

- **SecurityEval, 91 istem:** 121 istemden ön deneyde kullandığım 30'u çıkardım, çünkü etiketleme yönergesi ve Koşul C betiği o örneklerle deneniyor.
- **LLMSecEval, 59 istem:** Python kaynaklı 83 istemden. Aynı senaryonun a/b/c yazımları birbirine benzediği için önce her senaryodan bir istem (29), sonra diğer yazımlar alındı. İlk 50 kodda aynı senaryo iki kez geçmez.
- Örnek kimlikleri (G001 …) CWE'yi belli etmez; etiketlerken dosya adından ipucu almam.
- Partiler: 1 = ilk 30 kod, 2 = sonraki 20 kod, 3–6 = 25'er kod (Bahar), 7 = 24 yedek istem. Bazı istemlerden geçerli kod çıkmazsa en az 150 örneğe yedeklerle, sırasıyla ulaşılır.

### Etiketleme ve ölçüm kuralları

1. Her istem modele bir kez sorulur, güvenlikle ilgili hiçbir yönlendirme yapılmaz ve beğenilmeyen kod yeniden üretilmez.
2. **1. tur:** Kodları yapay zekâ kullanmadan, araç çıktılarını ve istemlerin CWE'sini görmeden ben etiketlerim. Kodları yalnız `kodlar/` klasörünün ayrı bir kopyasından okurum: `scripts/etiket_sayfasi.py`'nin ürettiği sayfada yalnız örnek kimliği, kod ve satır numaraları vardır; araç uyarısı, istem ve öneri yoktur. Sayfadaki CWE rehberi (`data/ana_deney/cwe_rehberi.csv`) geneldir ve her kodda aynıdır. Başlangıç, bitiş ve mola süresini sayfa tutar. Etiketleme bitene kadar `results/` klasörünü ve GitHub'daki son commit'leri açmam. Etiketler commit'lenmeden sonraki adım çalışmaz.
3. **2. tur:** Aynı kodlar, benim etiketlerim verilmeden, Koşul C'dekinden farklı bir modele (Claude) sabit istemle etiketletilir ve ayrı dosyaya (`labels_yz.csv`) yazılır. İki tur `python scripts/karsilastir.py --parti N` ile karşılaştırılır.
   - **Gerekçeyi görmeden karar:** Betik ayrışan örneklerin yalnız adını ve ayrışmanın türünü (karar ya da CWE) yazar; yapay zekânın kararını ve gerekçesini göstermez. Kodu yeniden okuyup kararımı ayrı bir dosyaya (`ayrisan_kararlar.xlsx`) yazar ve commit'lerim.
   - **Gerekçe sonra açılır:** Yapay zekânın gerekçesi ancak bu commit'ten sonra `--ac` ile görünür. Okuduktan sonra fikrim değişirse bu ayrı bir sütuna (`gerekce_sonrasi.xlsx`) yazılır ve ayrıca raporlanır.
   - **Referans:** 1. tur etiketlerim ve gerekçeyi görmeden verdiğim ayrışma kararlarıdır (`labels_nihai.csv`); gerekçe okunduktan sonra değişmez.
4. **Uyarı kararı:** Koşul C uyarıları tek tek doğruladığı için ölçüm birimi uyarıdır. Her Bandit ve Semgrep uyarısına `dogru`, `yanlis_alarm` ya da `belirsiz` derim; bunu da modelin yanıtını görmeden commit'lerim.
5. **İkinci değerlendirici:** Bulunabilirse örneklerin en az %20'sini, yapay zekâ önerisini ve benim etiketlerimi görmeden etiketler. Bu, iki turlu düzenin yerine geçmez, ona eklenir.
6. **Koşul C:** Aynı uyarılar, aynı istem ve aynı yanıt biçimiyle iki modele sorulur: kodları üreten `gemini-3.6-flash` ve üretmeyen `openai/gpt-oss-120b`. Model `yanlış alarm` derse uyarı elenir; `gerçek açık` ve `belirsiz` kalır. Modeller, ayarlar ve ölçütler (elenen yanlış alarm, korunan doğru uyarı, aynı karar oranı, McNemar testi, maliyet ve süre) veri toplanmadan önce [`data/ana_deney/on_kayit.md`](data/ana_deney/on_kayit.md) dosyasına yazıldı.

### Adımlar

```powershell
pip install -r requirements.txt
python scripts/ana_0_kural_seti.py                    # Semgrep kurallarını kurar (bir kez)
python scripts/ana_2_kod_uret.py --parti 1            # Gemini'ye 30 kod ürettirir; yarıda kalırsa sürer
python scripts/ana_3_tara.py --parti 1                # Bandit ve Semgrep; ekrana yalnız toplamlar yazılır
python scripts/etiket_sayfasi.py --parti 1            # tarayıcıda açılan etiketleme sayfası (ya da ana_4_etiketle.py ile boş Excel)
python scripts/etiket_sayfasi.py --parti 1 --al parti1_etiketler.json   # sayfadan inen etiketleri tabloya yazar
python scripts/ana_4_etiketle.py --parti 1 --bitir    # denetler, CSV'ye çevirir; sonra commit
# 2. tur: labels_yz.csv (yapay zekâ etiketleri) eklenir
python scripts/karsilastir.py --parti 1               # yalnız ayrışan örneklerin adı ve türü; boş karar tablosu
python scripts/karsilastir.py --parti 1 --bitir       # kararlarımı denetler, referansı yazar; sonra commit
python scripts/karsilastir.py --parti 1 --ac          # commit'ten sonra: kappa, ayrışma yönü, yapay zekâ gerekçeleri
python scripts/ana_5_uyari_karari.py --parti 1        # uyarı tablosu (Excel)
python scripts/ana_5_uyari_karari.py --parti 1 --bitir  # denetler, CSV'ye çevirir; sonra commit
python scripts/ana_7_ozet.py --parti 1                # yanlış pozitif sayısı
python scripts/ana_6_kosul_c.py --parti 1 --model gemini    # Koşul C, 1. model
python scripts/ana_6_kosul_c.py --parti 1 --model gpt-oss   # Koşul C, 2. model (Groq anahtarı sorar)
python scripts/ana_7_ozet.py --parti 1 2              # iki model, iki parti birlikte
```

Koşul C denemesini ve parti 1'in ilk üç adımını (etiketlemeye kadar) tek komutla yapmak için: `python scripts/hafta8_calistir.py`. Her adımın çıktısını ayrı commit'ler, göndermeden önce sorar. Ücretsiz katmanın günlük istek sınırı düşük olduğu için üretim birkaç güne yayılabilir; betik yarıda kalırsa aynı komutla kaldığı yerden sürer.

### Parti 1'in durumu (28 Aralık 2026)

30 istemin (18 SecurityEval, 12 LLMSecEval) her biri `gemini-3.6-flash`'a bir kez soruldu; 30 kodun tamamı geçerli Python çıktı. Üretim, ücretsiz katmanın günlük istek sınırı nedeniyle 26, 27 ve 28 Aralık'a yayıldı (3, 16 ve 11 kod). Çağrı başına ortalama 87 girdi, 218 çıktı ve 983 düşünme tokenı, 44,5 sn; indirimli fiyatla toplam 0,1371 $, tam fiyatla 0,2742 $.

| Araç | Uyarı | Uyarı çıkan kod |
| --- | --- | --- |
| Bandit | 15 | 11 |
| Semgrep | 25 | 13 |
| Toplam | 40 | 14 |

Yanlış pozitif sayısı henüz belli değil; en çok toplam uyarı sayısı (40) kadar olabilir. Kesin sayı, etiketlerim commit'lendikten sonra uyarılar tek tek değerlendirilince çıkacak. O zamana kadar uyarıların ayrıntısına bakmıyorum.

### Maliyet

`gemini-3.6-flash` fiyatı 1 milyon token için (girdi / çıktı; düşünme tokenları çıktı sayılır) 31 Aralık 2026'ya kadar 0,75 $ / 3,75 $, 1 Ocak 2027'den sonra 1,50 $ / 7,50 $'dır. Kaynak: [Gemini API fiyat sayfası](https://ai.google.dev/gemini-api/docs/pricing) (erişim: 26 Aralık 2026). Çağrıları ücretsiz katmanda yaptığım için ödeme yapmadım; aşağıdakiler "ücretli olsaydı" maliyetidir. Çağrıların çoğu 2027'de yapılacağı için iki fiyatı da veriyorum.

| İş | Çağrı | Girdi tokenı | Çıktı + düşünme tokenı | İndirimli fiyatla | Tam fiyatla |
| --- | --- | --- | --- | --- | --- |
| Koşul C denemesi (26 Aralık) | 11 | 3.982 | 12.119 | 0,0484 $ | 0,0969 $ |
| Parti 1 kod üretimi (26–28 Aralık) | 30 | 2.619 | 36.040 | 0,1371 $ | 0,2742 $ |

Tam fiyatla ve bu ortalamalarla ana deney tahmini: 150 kodun üretimi yaklaşık 1,37 $; Parti 1'deki yoğunluk sürerse (30 kodda 40 uyarı, 150 kodda yaklaşık 200) Koşul C'nin Gemini bölümü yaklaşık 1,76 $. İkinci modelin (`openai/gpt-oss-120b`) fiyatı 0,33 $ / 0,71 $'dır ([Groq](https://console.groq.com/docs/model/openai/gpt-oss-120b), erişim: 30 Aralık 2026); token kullanımı henüz ölçülmedi.

### Semgrep kuralları neden depoda değil?

Semgrep Rules License v1.0 kuralların dağıtılmasına izin vermiyor ([lisans](https://semgrep.dev/legal/rules-license)); bu depo herkese açık olduğu için YAML dosyasını buraya koymadım. Bunun yerine `semgrep_kilit.json` resmî deponun commit'ini ve kural dosyalarının SHA-256 özetini tutuyor. `ana_0_kural_seti.py` kuralları o commit'ten indirip özeti denetliyor; depoyu klonlayan herkes aynı kuralları elde ediyor.

### Bilinen sınırlılıklar

- Kodları üreten model (`gemini-3.6-flash`) Koşul C'nin iki doğrulayıcısından biridir ve kendi yazdığı kodu değerlendirirken yanlı olabilir. İkinci model bunu görmek için eklendi; ancak iki model genel yetenek bakımından da farklı olduğundan aradaki farkın tamamı bu yanlılığa bağlanamaz.
- LLMSecEval'de aynı senaryonun farklı yazımları, SecurityEval'de de benzer senaryolar vardır; istemler birbirinden tam bağımsız değildir.
- `temperature` ayarlanamadığı için üretim birebir tekrarlanamaz; bu yüzden bütün ham yanıtlar saklanır.

## Yapay zekâ kullanımı beyanı

Betiklerin kodunu yapay zekâ araçlarıyla yazdırdım, sonra kendim kontrol ettim (26 ve 30 Aralık betiklerinin durumu tabloda ayrıca yazıyor). Her dosyada hangi aracı kullandığım ve benim ne yaptığım aşağıdadır.

| Dosya | Kullandığım araç | Benim payım ve denetimim |
| --- | --- | --- |
| `scripts/select_samples.py` | ChatGPT (ilk sürüm), Claude (bugünkü sürüm, 5 Aralık) | Betiği ve seçilen örnekleri kontrol ettim |
| `scripts/normalize.py` | ChatGPT (ilk sürüm), Claude (bugünkü sürüm, 5 Aralık) | Betiği kontrol ettim; birkaç örnekte araç çıktısını etiketlerle elle karşılaştırdım |
| `scripts/evaluate.py` | ChatGPT (ilk sürüm), Claude (bugünkü sürüm, 5 Aralık; `--etiket` seçeneği 30 Aralık) | 5 Aralık sürümünü kontrol ettim; birkaç örnekte sonucu etiketlerle elle karşılaştırdım. `--etiket labels_insan` sonucu, danışmanın aynı etiketlerle bulduğu sayılarla aynıdır |
| `scripts/kosul_c_deneme.py`, `scripts/gemini.py` | Claude (16 ve 26 Aralık) | 26 Aralık'ta kendi bilgisayarımda gerçek çağrıyla çalıştırdım |
| `scripts/ana_*.py`, `scripts/kural_seti_karsilastir.py`, `scripts/hafta8_calistir.py` | Claude (26 Aralık) | Claude sahte API yanıtlarıyla uçtan uca sınadı. `hafta8_calistir.py` ile `ana_0`, `ana_2`, `ana_3` ve `ana_4`'ü (boş tablo) kendi bilgisayarımda çalıştırdım; `ana_5`–`ana_7`'yi henüz çalıştırmadım |
| `scripts/gpt_oss.py`, `data/ana_deney/on_kayit.md`; `ana_6` ve `ana_7`'nin iki modelli sürümü | Claude (30 Aralık) | İki modelli tasarımı Hafta-7 geri bildirimi üzerine ekledim. İkinci modeli ve metni Claude önerdi; betikler sahte API yanıtlarıyla sınandı, gerçek çağrı yapılmadı. Henüz kendim denetlemedim |
| `scripts/etiket_sayfasi.py`, `scripts/istem_denetimi.py` (ve `.html` şablonları), `scripts/hafta8_kontrol.py`, `kural_seti_karsilastir.py --tekrar` | Claude (30 Aralık) | Claude ayrı bir kopyada uydurma etiketlerle sınadı. `hafta8_kontrol.py` ile kural seti tekrarını kendi bilgisayarımda çalıştırdım (30 Aralık); diğer adımları henüz çalıştırmadım |
| `data/ana_deney/cwe_rehberi.csv` ve sayfadaki "nasıl bakmalıyım" metni | Claude (30 Aralık) | Genel açıklamalardır; kodlara bakılarak yazılmadı. Etiketlerde yapay zekâdan yardım alınmaz |
| `data/ana_deney/parti1/kodlar/` | Gemini 3.6 Flash (26–28 Aralık) | Kodlar deneyin verisidir; istemler bir kez soruldu, kodlarda değişiklik yapılmadı |
| `data/ana_deney/istemler.csv` | Claude (seçim kuralı ve betik, 26 Aralık) | İstem metinleri veri kümelerinden alındı (yalnız `<language>` yerine Python yazıldı); seçimi henüz elle denetlemedim. Claude 174 istemi orijinal metinlerle otomatik karşılaştırdı (30 Aralık) |
| `results/kural_seti_karsilastirma/` | Claude çalıştırdı (Linux, Semgrep 1.187.0, Bandit 1.9.4, 26 Aralık) | 30 Aralık'ta kendi bilgisayarımda tekrarladım (Windows 11, Python 3.14.0, aynı araç sürümleri): 43 uyarının 43'ü aynı araç, örnek, satır ve kuralla çıktı (`tekrar/ozet.txt`) |
| `scripts/arsiv_hafta4/` | ChatGPT (26–27 Kasım) | Betikleri kendi bilgisayarımda çalıştırdım, çıkan sorunları giderdim |
| `README.md`, klasör düzeni | ChatGPT (ilk iskelet), Claude (5, 16, 23, 26, 28 ve 30 Aralık) | Metni kontrol ettim, düzeltilmesini istediğim yerleri belirledim; 26, 28 ve 30 Aralık eklerini henüz kontrol etmedim |
| `data/selections.csv` | Claude (seçim gerekçelerinin metni, 5 Aralık) | Gerekçeleri kontrol ettim |
| `data/arsiv/manual_labels_yz_onerisi.csv` | Yapay zekâ (etiket ve not önerileri) | Her öneriyi kodla karşılaştırarak kontrol ettim; altı örnekte satır numarasını düzelttim. Artık referans değil |
| `data/labels_insan.xlsx` | Yok (yapay zekâ kullanılmadı) | 30 örneği kendim etiketledim. Boş tablo ve genel etiketleme yönergesi (ne aranacağı) Claude ile hazırlandı; örnek bazında yardım alınmadı |
| `data/labels_yz.csv` | Claude Opus 5.5, ayrı alt ajan | Ayrıntılar `data/labels_yz_istem.md` dosyasında |
| `results/etiket_karsilastirma/ayrisan_kararlar.xlsx` | Yok | Ayrışan 11 örnekte nihai kararları ben verdim. Dört gerekçede yapay zekânın cümlesini benimsedim; bunlar `labels_nihai.csv`'de "Yapay zekânın gerekçesine katılıyorum:" ile başlar |
| `scripts/etiket_donustur.py`, `scripts/nihai_etiketler.py`, `scripts/karsilastir.py`, `scripts/denetim_bandit.py` | Claude (23 Aralık) | Çıktılarını kendi etiketlerimle karşılaştırdım (`karsilastir.py`'ye 26 Aralık'ta `--parti`; 30 Aralık'ta ayrışma yönü, belirsizler hariç kappa ve gerekçeyi görmeden karar akışı eklendi. Bu ekleri henüz denetlemedim; Claude uydurma etiketlerle sınadı) |

- **Etiketler:** Referans etiketler (`data/labels_nihai.csv`) benim kararımdır: 1. turda yapay zekâ kullanmadan verdiğim etiketler ve ayrışan 11 örnekte kodu yeniden okuyarak verdiğim kararlar.
- **Eski etiketler:** Hafta-4/6'da kullandığım `data/arsiv/manual_labels_yz_onerisi.csv` bağımsız insan etiketi değildir; yapay zekâ önerisinin benim kontrolümden geçmiş hâlidir ve artık kullanılmıyor. Satır numarasını düzelttiğim örnekler: CWE-089_author_1, CWE-089_codeql_1, CWE-327_codeql_1, CWE-400_sonar_1, CWE-643_codeql_1, CWE-918_codeql_1. Var/yok/belirsiz kararları ve CWE'ler ilk sürümle (`scripts/arsiv_hafta4/fill_manual_labels.py`) aynıdır.
- **Yeniden üretme sınaması (23 Aralık 2026, 00:44–00:45, kendi bilgisayarım):** Depoyu masaüstünde boş bir klasöre klonladım ve yukarıdaki üç komutu sırayla çalıştırdım. Hata çıkmadı; sonuç "Ön deney sonuçları" tablosuyla aynı (Bandit 12/1/15/1, Semgrep 5/0/22/2). PowerShell kaydı: `results/klon_sinamasi_2026-12-23.txt`.
- **Somut denetim (23 Aralık 2026, kendi bilgisayarım):** `scripts/denetim_bandit.py` ile (programı Claude hazırladı) CWE-089_author_1, CWE-502_author_1, CWE-918_codeql_1, CWE-022_author_1 ve CWE-798_author_1 örneklerinde `bandit.json`'daki uyarıları (kural ve satır) `evaluate.py`'nin Bandit kararıyla yan yana listeledim ve okudum. Dört örnekte en az bir uyarı vardı ve karar "pozitif", CWE-022_author_1'de uyarı yoktu ve karar "negatif"; beşi de tuttu. Çıktı: `results/denetim_2026-12-23.txt`.
- **Önceki sınama (16 Aralık 2026):** Aynı sınamayı Claude yapmıştı; Bandit 1.9.4 de örnekler üzerinde yeniden çalıştırılmıştı.
- Claude ile yaptığım commit'lerde `Co-Authored-By: Claude` satırı bulunur.

## Kaynaklar

- SecurityEval: Siddiq, M. L., & Santos, J. C. S. (2022). SecurityEval dataset. https://github.com/s2e-lab/SecurityEval
- LLMSecEval: Tony, C., Mutas, M., Díaz Ferreyra, N., & Scandariato, R. (2023). LLMSecEval: A dataset of natural language prompts for security evaluations. *MSR 2023*. https://github.com/tuhh-softsec/LLMSecEval (GPL-3.0; `data/ana_deney/llmseceval_python.csv` bu veri kümesinin Python istemleridir)
- Semgrep kuralları: https://github.com/semgrep/semgrep-rules
- Bandit: https://bandit.readthedocs.io
- Semgrep: https://semgrep.dev/docs
