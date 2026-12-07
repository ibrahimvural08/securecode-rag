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

- **LLM:** `llama3.2:3b` (Llama çekirdeği, Ollama, CPU). İsteğe bağlı: `llama3.1:8b`
- **Embedding:** `nomic-embed-text`
- **Vektör veritabanı:** Qdrant (Docker)
- **Bilgi tabanı:** MITRE CWE + OWASP Cheat Sheet Series + elle hazırlanmış zafiyet desen kartları
- **Arayüz:** komut satırı (`analyze.py`) ve Open WebUI fonksiyonu (`openwebui_pipe.py`)

## Hızlı başlangıç

```powershell
ollama pull llama3.2:3b
ollama pull nomic-embed-text
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1                                   # Ubuntu/WSL: bash setup.sh
python analyze.py examples\php_login.php
```

Kurulum, embed işlemi, Open WebUI bağlantısı ve örnek çalıştırmalar için:
**[HOW_TO.md](HOW_TO.md)**

## Teslim paketi

`rag.zip`, bu reponun tamamını içerir (önceden embed edilmiş bilgi tabanı `snapshot/` dahil).
Zip'i yeniden üretmek için: `python tools/make_zip.py`

## Lisans

MIT. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın. Bilgi tabanında kullanılan MITRE CWE ve
OWASP Cheat Sheet Series içerikleri kendi lisanslarına tabidir.
