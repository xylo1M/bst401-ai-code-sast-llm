# BST401 – AI Code SAST & LLM

Bu proje, SecurityEval veri kümesinden seçilen Python kod örneklerini Bandit ve Semgrep ile statik olarak analiz ederek araçların güvenlik açığı tespit performanslarını karşılaştırmayı amaçlar. Bulgular, elle oluşturulan referans etiketlerle karşılaştırılarak precision, recall ve F1 ölçütleri üzerinden değerlendirilir.

## Kurulum (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
bandit --version
semgrep --version
```
Gerçek sürüm çıktılarını buraya ve requirements.txt dosyasına kaydedin:
- Bandit: BURAYA_KURULAN_SURUMU_YAZIN
- Semgrep: BURAYA_KURULAN_SURUMU_YAZIN

## Veri
Her seçilen SecurityEval örneğini `samples/<sample_id>.py` adıyla kaydedin. Kaynak veri kümesi kimliğini ve seçim gerekçesini `data/selections.csv` dosyasına yazın. Başlangıç paketinde veri örnekleri veya deney sonucu uydurulmamıştır.

## Tarama
```powershell
bandit -r samples -f json -o results/raw/bandit.json
semgrep scan --config p/python --json --output results/raw/semgrep.json samples
```
Ham JSON çıktıları değiştirmeyin.

## Ortak şema ve değerlendirme
```powershell
python scripts/normalize.py
```
`results/processed/findings.csv` ortak şeması: `sample_id, tool, file, line, rule_id, cwe, severity`

Elle etiketleri `data/manual_labels.csv` dosyasına girdikten sonra:
```powershell
python scripts/evaluate.py
```
TP/FP/FN/TN, örnek düzeyinde hesaplanır: bir örnekte en az bir bulgu varsa araç o örneği pozitif sayar. CWE ve satır eşleşmeleri ayrıca elle karşılaştırılmalıdır. Gerçek taramalar yapılmadan sonuç tablosu doldurulmamalıdır.

## Kullanılan Araçların Sürümleri

- Python: 3.14.0
- Bandit: 1.9.4
- Semgrep: 1.187.0