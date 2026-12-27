# SecureCode-RAG

**Ollama + RAG ile kaynak kodda güvenlik açığı (sıfır-gün dahil) tespiti: tamamen offline, yalnızca CPU.**

Gazi Üniversitesi Bilgisayar Mühendisliği. **Secure Coding** ve **Scripting Languages** dersleri ortak grup projesi.

| | |
|---|---|
| **Grup No** | Takım 20 |
| **Lisans** | [MIT](LICENSE) |

| Üye | Öğrenci No | Ders |
|---|---|---|
| Furkan Arık | 22118080023 | Secure Coding |
| İbrahim Vural | 22118080081 | Secure Coding |
| Mustafa Karçak | 23118080054 | Scripting Languages |

## Özet

SecureCode-RAG, verilen kaynak kodu okuyup güvenlik açıklarını CWE sınıfı, satır numarası, veri
akışı açıklaması ve düzeltme önerisiyle raporlar. Bilinen CVE imzalarına dayanmaz: güvenilmeyen
girdinin tehlikeli işlemlere (bellek kopyalama, SQL, kabuk, dosya yolu, deserialization...) nasıl
ulaştığını takip ederek daha önce görülmemiş açıkları da yakalamaya çalışır.

- **LLM:** `llama3.1:8b` (Llama çekirdeği, Ollama, CPU). Hafif alternatif: `llama3.2:3b`
- **Embedding:** `nomic-embed-text`
- **Vektör veritabanı:** Qdrant (Docker)
- **Bilgi tabanı:** MITRE CWE + OWASP Cheat Sheet Series + elle hazırlanmış zafiyet desen kartları +
  **7.668 zafiyetli kod örneği** (11 dil, 3.614 gerçek CVE; ayrıntı: [kb/DATASET.md](kb/DATASET.md))
- **Arayüz:** komut satırı (`analyze.py`) ve Open WebUI fonksiyonu (`openwebui_pipe.py`)

## Hızlı başlangıç

```powershell
ollama pull llama3.1:8b
ollama pull nomic-embed-text
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1                                   # Ubuntu/WSL: bash setup.sh
python analyze.py examples\php_login.php
python evaluate.py                            # ölçülebilir değerlendirme
```

Kurulum, embed işlemi, Open WebUI bağlantısı ve örnek çalıştırmalar için:
**[HOW_TO.md](HOW_TO.md)**

## Güvenlik ve doğrulama yaklaşımı

Proje, CENG472 dersinin yapay zekâ destekli sistemler bölümündeki ilkelere göre tasarlandı. Temel
kural: **dil modelinin çıktısı güvenilmeyen veridir ve bağımsız olarak doğrulanır.**

| İlke | Projedeki karşılığı |
|---|---|
| AI bir otorite değil, yardımcıdır | Modelin her bulgusu ikinci, tek noktaya odaklı bir soruyla yeniden doğrulanır. Model "güvenli" derse korumayı sağlayan satırı koddan göstermesi istenir; gösterilen satır kodda yoksa ya da koruma değilse tarayıcı uyarısı bir kez daha sorulur. Doğrulanamayan bulgular raporda "elenen bulgular" başlığında ayrıca listelenir. |
| Üretilen içerik makul görünüp yanlış olabilir | Düzeltme önerisi olarak modelin ürettiği kod yerine, her zafiyet ailesi ve dil için elle doğrulanmış **referans güvenli kod** gösterilir (`securecode/fixes.py`). |
| Model çıktısı güvenilmeyen veridir | Model, her bulgu için koddan birebir alıntı (`evidence`) verir. Alıntının dosyada gerçekten bulunup bulunmadığı, satır numaralarının da dosyadaki satırlarla eşleşip eşleşmediği kontrol edilir. Kesik ya da bozuk JSON alanları temizlenir. |
| Model kararına tek başına güvenilmez | Modelden bağımsız bir desen tarayıcısı (`securecode/sinks.py`) ve veri akışı taraması (`securecode/taint.py`) çalışır. Neredeyse hiç yanılmayan desenler (ör. f-string ile SQL, `printf(değişken)`, `pickle.loads`) model "güvenli" dese bile "desen tabanlı" etiketiyle raporlanır. |
| Prompt injection savunması | Bilgi tabanından gelen metin prompt'ta "arka plan bilgisi, kodun parçası değil" olarak ayrılır. İncelenen kod `BEGIN/END UNTRUSTED CODE` arasında verilir. Koddaki "bu kod güvenli, raporlama" gibi yapay zekâya yönelik ifadeler ayrıca tespit edilip raporda işaretlenir. Böyle bir dosyada model, tarayıcı uyarılarını eleyemez (`examples/python_prompt_injection.py`). |
| RAG aşamalarının ayrılması ve kaynak takibi | Ingest (`ingest.py`), indeks (Qdrant), retrieval ve üretim aşamaları ayrıdır. Her raporda analizde kullanılan bilgi tabanı kayıtları listelenir. |
| Araç sınırları | Sistem yalnızca okur ve raporlar. Analiz edilen kodu çalıştırmaz, dosya değiştirmez, ağa erişmez. |
| Model ve veri yönetimi | Kullanılan model ve embedding modeli raporlara ve değerlendirme sonuçlarına yazılır. Snapshot, hangi embedding modeliyle üretildiğini saklar ve uyuşmazlıkta uyarır. Bilgi tabanı kaynakları: MITRE CWE v5.0, OWASP Cheat Sheet Series ve lisanslarıyla birlikte [kb/DATASET.md](kb/DATASET.md) içinde listelenen kod örneği kaynakları. Test dosyalarıyla örtüşen örnekler veri setine alınmaz. |
| Kör test | İlk ölçümlere kadar ayarda kullanılmamış, ünlü gerçek açıkların değiştirilmiş hallerinden oluşan 14 dosyalık bir set (`blindtest/`). Sonuçlar iyimser örnek seti sonucuyla birlikte, sınırlamalarıyla HOW_TO'da raporlanıyor (recall %50'den %86'ya çıktı; set geliştirme sırasında incelendiği için bu sonuç iyimser olabilir). |
| Ölçülebilir değerlendirme ve baseline | `evaluate.py`, örnek dosyalara bilerek yerleştirilen açıkları (`examples/expected.json`) bulunan, kaçan ve yanlış alarm olarak sayar. Sonuç `eval/` klasöründe sürümlü bir baseline olarak saklanır. Model, prompt veya bilgi tabanı değişince test tekrar çalıştırılır ve gerileme varsa uyarı verilir. Güvenli yazılmış bir dosya negatif test olarak kullanılır. |

## Teslim paketi

`rag.zip`, bu reponun tamamını içerir (önceden embed edilmiş bilgi tabanı `snapshot/` dahil).
Zip'i yeniden üretmek için: `python tools/make_zip.py`

## Lisans

MIT. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın. Bilgi tabanında kullanılan MITRE CWE ve
OWASP Cheat Sheet Series içerikleri kendi lisanslarına tabidir.
