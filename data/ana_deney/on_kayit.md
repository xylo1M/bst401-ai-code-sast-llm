# Koşul C ön kaydı: iki doğrulayıcı model

**Yazıldığı tarih:** 30 Aralık 2026. Bu dosya, ana deneyde Koşul C için hiçbir çağrı yapılmadan önce commit'lendi. `ana_6_kosul_c.py`, bu dosya commit'li değilse çalışmaz. Sonradan değişiklik gerekirse eski metin silinmez; tarih ve nedeniyle en alta eklenir.

**Bu tarihte bildiklerim:** Parti 1'in toplam uyarı sayısı (40 uyarı, 14 kod) ve 5 ön deney örneğindeki 11 uyarıya `gemini-3.6-flash`'ın verdiği yanıtlar. Parti 1'in etiketleri ve uyarı kararları henüz yok.

## Soru

Koşul C'nin sonucu, doğrulayıcı modelin kodu üreten modelle aynı olup olmamasına bağlı mı?

Kodları `gemini-3.6-flash` üretti. Aynı model kendi kodundaki uyarıyı da doğrularsa kendi çıktısına yakın davranabilir (Panickssery ve ark., 2024; Zheng ve ark., 2023). Bu yüzden Koşul C iki modelle çalıştırılır.

## Modeller ve ayarlar

| | 1. model | 2. model |
| --- | --- | --- |
| Model | `gemini-3.6-flash` | `openai/gpt-oss-120b` |
| Geliştirici / erişim | Google / Gemini API | OpenAI / Groq API |
| Kodlarla ilişkisi | Kodları üreten model | Kodları üretmedi |
| Düşünme düzeyi | `medium` | `medium` |
| Diğer ayarlar | `temperature` API'de yok sayılıyor | `temperature` 0,6; `top_p` 0,95; `seed` 2026; `max_completion_tokens` 4096 |
| Fiyat (1 milyon token, girdi/çıktı) | 31 Aralık 2026'ya kadar 0,75 $ / 3,75 $; sonra 1,50 $ / 7,50 $ | 0,33 $ / 0,71 $ |

**İkinci model neden bu?** Geliştiricisi hem kodları üreten Gemini'den (Google) hem de 2. tur etiketlerini veren Claude'dan (Anthropic) farklı. Ağırlıkları açık olduğu için aynı model ileride başka bir yerde de çalıştırılabilir. Ücretsiz katmanda kullanılabiliyor ve yanıtı aynı JSON biçimine zorlayabiliyor. Kaynaklar `scripts/gpt_oss.py` dosyasının başında.

**İki modelde aynı olanlar:** uyarılar, istem metni (`scripts/kosul_c_deneme.py` içindeki `ISTEM`), yanıt alanları ve sıraları (`SEMA_IKI_MODEL`). 5 örneklik denemeden tek fark, beş yanıt alanının hepsinin zorunlu olmasıdır; Groq zorunlu olmayan alanı kabul etmiyor.

**Her çağrıda kaydedilenler:** model adı ve sürümü, tarih ve saat, ayarlar, istem, ham yanıt, token sayıları ve süre.

## Veri

- Parti 1 ve Parti 2'deki geçerli kodların bütün Bandit ve Semgrep uyarıları (ilk 50 kod). Ana sonuç iki parti birlikte hesaplanır; parti sonuçları ayrıca verilir.
- Her uyarı için benim kararım (`dogru`, `yanlis_alarm`, `belirsiz`) iki modelin yanıtından önce commit'lenir.
- Modele örneğin adı, CWE kategorisi, etiketim ve uyarı kararım gönderilmez.

## Kararların işlenmesi

- Model `yanlış alarm` derse uyarı **elenir**. `gerçek açık` ve `belirsiz` derse **kalır**.
- Yanıt istenen biçimde değilse aynı istem en çok iki kez daha sorulur; bozuk yanıtlar da saklanır. Üçü de bozuksa karar `biçim hatası` olur ve uyarı kalmış sayılır. Kural iki modelde aynıdır.
- İnsan kararı `belirsiz` olan uyarılar 1, 2 ve 4. ölçüte girmez; sayısı yazılır. 3. ölçüte girer.

## Ölçütler

1. **Elenen yanlış alarm oranı** (model başına, %95 Wilson güven aralığıyla): elenen yanlış alarm / bütün yanlış alarmlar.
2. **Korunan doğru uyarı oranı** (model başına, %95 Wilson güven aralığıyla): kalan doğru uyarı / bütün doğru uyarılar.
3. **Aynı karar oranı** (%95 Wilson güven aralığıyla): iki modelin aynı uyarıya aynı kararı (`gerçek açık`, `yanlış alarm`, `belirsiz`) verdiği uyarıların oranı. Yanında, kararın sonucunun (elendi/kaldı) aynı olduğu uyarıların oranı da verilir.
4. **McNemar testi** (kesin, iki yönlü; anlamlılık sınırı 0,05): her uyarıda modelin sonucu doğru mu? Doğru sonuç, yanlış alarmı elemek ya da doğru uyarıyı korumaktır. Yalnız birinin doğru bildiği uyarılar karşılaştırılır. **Ana test** bütün uyarılar üzerindedir; yanlış alarmlar ve doğru uyarılar için ayrı tablolar yalnız betimseldir.
5. **Maliyet ve süre** (model başına): token sayıları, ücretli katman fiyatıyla maliyet, çağrı başına ortalama süre.

Hepsini `python scripts/ana_7_ozet.py --parti 1 2` hesaplar. Bunların dışındaki her inceleme raporda "sonradan yapılan inceleme" diye ayrılır.

## Sonuç nasıl yorumlanacak?

- McNemar'da p < 0,05 ise iki modelin doğrulama başarısı farklıdır; yönü tablodan okunur.
- p ≥ 0,05 "fark yok" demek değildir. Yalnız bir modelin doğru bildiği uyarı 6'dan azsa testin 0,05'in altına inmesi zaten mümkün değildir; o durumda sonuç yalnız betimsel verilir.
- **Tasarımın sınırı:** İki model yalnız "kodu üreten olup olmama" bakımından değil, genel yetenek bakımından da farklıdır. Bulunan farkın tamamı kendi çıktısını kayırmaya bağlanamaz. Bunu ayırmak için kodların bir bölümünü ikinci modele de ürettirmek gerekir; bu ön kaydın kapsamında değildir.
- Aynı koddan birden çok uyarı çıkabildiği için uyarılar tam bağımsız değildir; güven aralıkları olduğundan dar görünebilir. Uyarıların kaç koddan geldiği bu yüzden yazılır.

## Kaynaklar

- McNemar, Q. (1947). Note on the sampling error of the difference between correlated proportions or percentages. *Psychometrika, 12*(2), 153–157. https://doi.org/10.1007/BF02295996
- Panickssery, A., Bowman, S. R., & Feng, S. (2024). LLM evaluators recognize and favor their own generations. *Advances in Neural Information Processing Systems, 37*. https://doi.org/10.52202/079017-2197
- Zheng, L., Chiang, W.-L., Sheng, Y., ve ark. (2023). Judging LLM-as-a-judge with MT-Bench and Chatbot Arena. *Advances in Neural Information Processing Systems, 36*. https://arxiv.org/abs/2306.05685

## Değişiklikler

Yok.
