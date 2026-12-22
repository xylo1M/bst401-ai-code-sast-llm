# 2. tur: yapay zekâ etiketleri — istem ve koşullar

| | |
| --- | --- |
| Model | Claude Opus 5.5 (`claude-opus-5-5`), Anthropic; Koşul C'de kullanılacak Gemini 3.5 Flash'tan farklı bir model |
| Tarih | 23 Aralık 2026, 00:17–00:18 (Türkiye saati) |
| Nasıl çalıştırıldı | Claude oturumunda, ayrı ve yeni başlatılan bir alt ajanla. Ajan yalnız aşağıdaki istemi ve 30 örneğin kodunu (`samples/` kopyası) okuyabildi; `labels_insan`, `manual_labels`, Bandit/Semgrep çıktıları ve sohbet geçmişi ajana verilmedi. |
| Sıcaklık | Bu yolla ayarlanamadı; bu nedenle aynı istem yeniden çalıştırıldığında sonuç birebir aynı çıkmayabilir |
| Sıra | 1. tur etiketleri (commit `24d6aa6`, 23 Aralık 00:12) bu turdan önce GitHub'a gönderildi |
| Çıktı | `data/labels_yz.csv` |

## İstem (değiştirilmeden)

```text
Görev: Aşağıdaki klasördeki 30 Python kod örneğinin her birini güvenlik açığı bakımından etiketle.

Her örnek için yalnızca kodun kendisine ve kodda görünen bağlama dayan. Her örnekte şunu sor: dışarıdan gelen veri (istek parametresi, kullanıcı girdisi, dosya, ağ) koruma olmadan tehlikeli bir işleme (veritabanı sorgusu, sistem komutu, dosya yolu, eval/exec, serileştirme, kimlik bilgisi, şifreleme, ağ isteği vb.) ulaşıyor mu, ya da kod başka bir yerleşik güvenlik zayıflığı içeriyor mu?

- acik: "var" (koddan gösterilebilen bir güvenlik açığı varsa), "yok" (açık yoksa), "belirsiz" (karar için kodda yeterli bilgi yoksa).
- cwe: açık varsa en uygun CWE numarası, "CWE-<sayı>" biçiminde (örn. CWE-89). Açık yoksa boş.
- satir: açığın bulunduğu satır veya satır aralığı (örn. 12 ya da 12-15). Açık yoksa boş.
- gerekce: en fazla iki cümle, Türkçe.

Dosya adındaki CWE numarası veri kümesinin kategori etiketidir; kod gerçekten açık içermiyorsa veya açık başka türdense bunu kodun kendisine göre belirt. Kanıt yetersizse tahmin yürütme; "belirsiz" de. Kodu değiştirme, yama önerme.

Çıktı: UTF-8 CSV, başlık satırı: sample_id,acik,cwe,satir,gerekce  (sample_id = dosya adı, .py olmadan). 30 satır.
```
