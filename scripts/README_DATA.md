# Veri hazırlama

SecurityEval dataset.jsonl içindeki her kaydın ID ve Insecure_code alanlarını kullanın. Kod içeriğini değiştirmeden `samples/<sample_id>.py` dosyasına kaydedin. `selections.csv` içinde kaynak ID ve somut seçim gerekçesi bulunmalı.

30 örnek seçerken farklı CWE/güvenlik kategorilerini kapsayan dengeli bir örneklem hedefleyin. Gerçekte hangi örneklerin seçildiğini ve dağılımı CSV'ye yazın. Elle etiketlemede `vulnerable` alanına yes/no girin; CWE ve satır numarasını kodu inceleyerek doğrulayın. Emin değilseniz tahmin etmek yerine notes alanında belirsizliği belirtin.
