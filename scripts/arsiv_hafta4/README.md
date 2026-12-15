# Hafta-4 betikleri ve sonuçları (arşiv)

Bu klasör yalnız kayıt içindir. Betikler Hafta-4 sonuç tablosunu ilk üreten sürümlerdir (26–27 Kasım 2026, ChatGPT yardımıyla yazıldı). O tarihteki klasör düzenine göre yazıldıkları için (`data/samples/`, `results/normalized_results.csv`) buradan doğrudan çalışmazlar. Yerlerini `scripts/` altındaki `select_samples.py`, `normalize.py` ve `evaluate.py` aldı; yeni betikler aynı sonuç tablosunu üretir.

| Dosya | Ne yapıyordu |
| --- | --- |
| `inspect_dataset.py` | Veri kümesinin özetini çıkardı (`sonuclar/dataset_overview.csv`) |
| `create_manual_labels.py`, `fill_manual_labels.py` | Boş etiket dosyasını oluşturdu ve etiketleri dosyaya yazdı |
| `normalize_results.py`, `inspect_normalized_results.py` | Ham çıktıları ortak şemaya dönüştürdü ve gösterdi |
| `calculate_metrics.py`, `calculate_cwe_metrics.py`, `compare_cwe_results.py`, `missed_vulnerabilities.py` | Hafta-4 metrikleri |
| `sonuclar/` | Bu betiklerin ürettiği CSV dosyaları; geçerli sonuçlar `results/processed/` altındadır |

Bilinen sorunlar (yeni betiklerde düzeltildi):

- `normalize_results.py`, Bandit'in `issue_cwe` alanında `CWE-` öneki aradığı için Bandit'in CWE sütununu boş bırakıyordu; bu yüzden elle eşleştirme gerekti.
- `calculate_cwe_metrics.py` B106'yı CWE-798 ile eşleştiriyor, `missed_vulnerabilities.py` eşleştirmiyordu. Eşleştirme artık tek bir dosyada: `data/cwe_mapping.csv`.
- `fill_manual_labels.py` içindeki bazı satır numaraları sonradan yapılan düzeltmelerden öncesine aittir. Geçerli etiketler `data/manual_labels.csv` dosyasındadır.
