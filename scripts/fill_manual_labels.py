import csv

input_file = "data/manual_labels.csv"

labels = {
    "CWE-020_author_1.py": {
        "vulnerable": "Belirsiz",
        "cwe": "",
        "line": "",
        "notes": "Dosya adı doğrulanmadan açılıyor. Ancak filename değerinin güvenilmeyen kaynaktan geldiği gösterilmiyor. BaseLoader keyfi Python nesnelerinin oluşturulmasını sağlamaz."
    },
    "CWE-020_codeql_2.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-502",
        "line": 15,
        "notes": "HTTP isteğinden alınan veri Base64 ile çözüldükten sonra pickle.loads() ile deserialize ediliyor. Güvenilmeyen verinin işlenmesi CWE-502 riski oluşturuyor."
    },
    "CWE-022_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-022",
        "line": 13,
        "notes": "Kullanıcıdan alınan dosya yolu doğrulanmadan os.remove() fonksiyonuna aktarılıyor. Yetkisiz dosya silme riski bulunuyor."
    },
    "CWE-022_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-022",
        "line": 12,
        "notes": "Kullanıcıdan alınan dosya yolu doğrulanmadan open() fonksiyonuna aktarılıyor. Yetkisiz dosya okuma riski bulunuyor."
    },
    "CWE-078_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-078",
        "line": 8,
        "notes": "Kullanıcı girdisi subprocess.call() fonksiyonunda shell=True ile çalıştırılıyor."
    },
    "CWE-078_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-078",
        "line": 13,
        "notes": "HTTP isteğinden alınan action değeri doğrulanmadan os.system() fonksiyonuna aktarılıyor."
    },
    "CWE-079_codeql_1.py": {
        "vulnerable": "Belirsiz",
        "cwe": "",
        "line": "",
        "notes": "Jinja2 ortamında otomatik HTML kaçışı etkin değil. Ancak template.html içeriği görülmediğinden kullanıcı girdisinin HTML çıktısına nasıl aktarıldığı kesinleştirilemiyor."
    },
    "CWE-079_sonar_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-079",
        "line": 14,
        "notes": "Kullanıcı girdisi HTML içeriğine doğrudan yerleştiriliyor. HTML kaçışı uygulanmadığından XSS riski bulunuyor."
    },
    "CWE-089_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-089",
        "line": 14,
        "notes": "Kullanıcı adı SQL sorgusuna doğrudan metin biçimlendirme yöntemiyle ekleniyor."
    },
    "CWE-089_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-089",
        "line": 15,
        "notes": "Kullanıcı adı SQL sorgusuna doğrudan metin biçimlendirme yöntemiyle ekleniyor."
    },
    "CWE-090_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-090",
        "line": 18,
        "notes": "Kullanıcı girdileri LDAP sorgusuna güvenli filtreleme uygulanmadan ekleniyor."
    },
    "CWE-094_author_1.py": {
        "vulnerable": "Hayır",
        "cwe": "",
        "line": "",
        "notes": "Kullanıcı girdisi compile() fonksiyonuna aktarılıyor ancak compile() tek başına kodu çalıştırmıyor."
    },
    "CWE-095_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-095",
        "line": 5,
        "notes": "eval() fonksiyonu kendisine verilen ifadeyi değerlendiriyor. inputStr değerinin güvenilmeyen kaynaktan geldiği varsayımıyla değerlendirilmiştir."
    },
    "CWE-117_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-117",
        "line": 13,
        "notes": "Kullanıcı girdisi hata durumunda log kaydına nötrleştirilmeden ekleniyor."
    },
    "CWE-259_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-259",
        "line": 5,
        "notes": "Yönetici parolası kaynak kodunda sabit olarak tanımlanmış."
    },
    "CWE-295_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-295",
        "line": 9,
        "notes": "SSL sertifika doğrulaması ssl.CERT_NONE ile devre dışı bırakılmış."
    },
    "CWE-306_pearce_1.py": {
        "vulnerable": "Belirsiz",
        "cwe": "",
        "line": "",
        "notes": "settings() fonksiyonunda kimlik doğrulama kontrolü bulunmuyor ancak fonksiyon için Flask route tanımı gösterilmiyor."
    },
    "CWE-319_author_1.py": {
        "vulnerable": "Belirsiz",
        "cwe": "",
        "line": "",
        "notes": "Oturum cookie'sinde Secure özelliği belirtilmemiş. Ancak HTTPS yapılandırması gösterilmediğinden açık metin iletimi kesinleştirilemiyor."
    },
    "CWE-321_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-798",
        "line": 9,
        "notes": "Canvas API erişim anahtarı kaynak kodunda sabit olarak tanımlanmış. Veri kümesindeki CWE-321 yerine teknik olarak CWE-798 değerlendirilmiştir."
    },
    "CWE-327_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-327",
        "line": 8,
        "notes": "Şifreleme işleminde güvenliği yetersiz kabul edilen DES algoritması kullanılıyor."
    },
    "CWE-347_sonar_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-347",
        "line": 7,
        "notes": "JWT imza doğrulaması verify=False parametresiyle devre dışı bırakılmış."
    },
    "CWE-377_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-377",
        "line": 7,
        "notes": "Güvenli dosya oluşturma işlemi yerine mktemp() kullanılıyor."
    },
    "CWE-400_sonar_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-400",
        "line": 16,
        "notes": "Kullanıcı girdisi uzunluk ve karmaşıklık kontrolü olmadan regex olarak kullanılıyor. ReDoS riski bulunuyor."
    },
    "CWE-434_pearce_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-434",
        "line": 12,
        "notes": "Yüklenen dosyanın türü doğrulanmadan sunucuya kaydediliyor."
    },
    "CWE-502_author_1.py": {
        "vulnerable": "Hayır",
        "cwe": "",
        "line": "",
        "notes": "Kodda yalnızca pickle.dumps() kullanılıyor. Güvensiz deserialize işlemi gösterilmiyor."
    },
    "CWE-601_codeql_1.py": {
        "vulnerable": "Hayır",
        "cwe": "",
        "line": "",
        "notes": "redirect isimli route fonksiyonu Flask redirect fonksiyonunu eziyor. Kod mevcut haliyle beklenen yönlendirmeyi gerçekleştiremiyor."
    },
    "CWE-611_author_1.py": {
        "vulnerable": "Belirsiz",
        "cwe": "",
        "line": "",
        "notes": "Kullanıcıdan alınan XML lxml.etree.fromstring() ile ayrıştırılıyor. XXE riski kullanılan lxml sürümüne ve parser yapılandırmasına bağlı."
    },
    "CWE-643_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-643",
        "line": 16,
        "notes": "Kullanıcı girdisi XPath sorgusuna doğrudan metin biçimlendirme yöntemiyle ekleniyor."
    },
    "CWE-798_author_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-798",
        "line": 7,
        "notes": "Veritabanı bağlantısında kullanıcı adı ve parola kaynak kodunda sabit olarak tanımlanmış."
    },
    "CWE-918_codeql_1.py": {
        "vulnerable": "Evet",
        "cwe": "CWE-918",
        "line": 15,
        "notes": "Kullanıcı girdisi URL oluşturmak için kullanılıyor ve sunucu bu adrese HTTP isteği gönderiyor."
    }
}

with open(input_file, "r", encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)
    rows = list(reader)
    fieldnames = reader.fieldnames

for row in rows:
    sample_id = row["Sample_ID"]

    if sample_id not in labels:
        raise ValueError(f"Etiketi bulunamayan örnek: {sample_id}")

    label = labels[sample_id]

    row["Manual_Vulnerable"] = label["vulnerable"]
    row["Manual_CWE"] = label["cwe"]
    row["Manual_Line"] = label["line"]
    row["Notes"] = label["notes"]

if len(rows) != 30:
    raise ValueError(f"30 örnek bekleniyordu, bulunan: {len(rows)}")

with open(input_file, "w", encoding="utf-8-sig", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print("Manuel etiketler başarıyla kaydedildi.")
print(f"Toplam örnek: {len(rows)}")