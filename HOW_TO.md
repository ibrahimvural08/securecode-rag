# SecureCode-RAG: Kurulum ve Kullanım Kılavuzu (How to Implement)

Bu doküman, SecureCode-RAG'in **Ollama** üzerinde, **Windows (PowerShell)** veya **Ubuntu / WSL**
ortamında nasıl kurulacağını, bilgi tabanının nasıl embed edileceğini, modelin nasıl bağlanacağını
ve sistemin örnek kodlarla nasıl çalıştırılacağını adım adım anlatır.

Sistem kurulduktan sonra **tamamen internetsiz** ve **yalnızca CPU** ile çalışır.

---

## 1. Sistem ne yapıyor?

Verilen kaynak kodda (C, C++, Python, PHP, Java, JavaScript, C#, Go...) güvenlik açıklarını bulur.
Açığın bilinen bir CVE olması gerekmez: model, veri akışını (güvenilmeyen girdi → tehlikeli işlem)
takip ederek **sıfır-gün** açıklarını yakalamaya çalışır. RAG bilgi tabanı, modele her açık türünün
tanımını, açıklı/düzeltilmiş kod örneklerini ve önlemlerini sağlar.

```
            ┌────────────── Bilgi tabanı (bir kere embed edilir) ───────────────┐
            │ MITRE CWE (~950 zafiyet) + OWASP Cheat Sheets + elle hazırlanmış   │
            │ zafiyet desen kartları  ──►  nomic-embed-text  ──►  Qdrant         │
            └────────────────────────────────────────────────────────────────────┘
                                                   ▲ benzerlik araması
Kaynak kod ─► dil tespiti ─► satır numaralama ─► sink ön taraması ─┤
                                                   │ (riskli satırlar + aday CWE'ler)
                                                   ▼
                     llama3.2:3b (Ollama, CPU)  ◄── kod + ilgili CWE/OWASP bağlamı
                                                   │
                                                   ▼
             Rapor: açık adı, CWE, satır, veri kaynağı, neden, nasıl tetiklenir, düzeltme
```

**Neden bu tasarım?** Küçük (3B) modeller tek başına uzun kodda açıkları kaçırabilir. Bu yüzden:
1. **Sink ön taraması** (`securecode/sinks.py`, ~75 kural) riskli satırları işaretler ve modelin
   dikkatini oraya çeker. Bu işaretler kanıt değil, ipucudur. Doğrulamayı model yapar.
2. **Çok sorgulu retrieval**: hem kodun kendisiyle hem de her riskli satırın açıklamasıyla
   Qdrant'ta arama yapılır, ilgili CWE kayıtları doğrudan da çekilir.
3. **Odaklı doğrulama**: modelin ilk geçişte değinmediği her riskli satır, kısa ve tek noktaya
   odaklı ikinci bir soruyla ("bu satır açık mı?") tekrar sorulur. Küçük modeller tek bir noktaya
   odaklanınca çok daha isabetli çalışıyor.
4. **Yapılandırılmış çıktı**: model JSON döner; satır numaraları doğrulanır, uydurma satırlar
   atılır. Önem derecesi CWE'ye göre sabit bir tablodan atanır.
5. Uzun dosyalar 140 satırlık, çakışan pencerelere bölünür.

---

## 2. Gereksinimler

| Bileşen | Sürüm / Not |
|---|---|
| Ollama | 0.3+ (`/api/embed` gerekir) |
| Docker | Qdrant vektör veritabanı için |
| Python | 3.9+ (tek bağımlılık: `requests`) |
| RAM | En az 8 GB (3B model için ~3 GB yeterli) |
| GPU | **Gerekmez** |

### Model seçimi (indirilecek LLM)

| Rol | Model | Boyut | Not |
|---|---|---|---|
| **Ana model (önerilen)** | `llama3.2:3b` | ~2.0 GB | Llama çekirdeği, CPU'da makul hızda |
| Daha güçlü (opsiyonel) | `llama3.1:8b` | ~4.9 GB | Daha iyi akıl yürütme, CPU'da 2–3 kat yavaş |
| Alternatif | `qwen2.5:3b` / `qwen3:4b` | ~2–2.5 GB | Qwen çekirdeği |
| Embedding | `nomic-embed-text` | ~270 MB | Bilgi tabanı ve sorgular için |

Büyük modeller ve kod tamamlama (codex türü) modelleri bilinçli olarak kullanılmadı. Başarıyı
model boyutu yerine RAG bilgi tabanının kalitesi belirliyor.

---

## 3. Kurulum: Windows (PowerShell)

### 3.1 Hızlı kurulum (tek komut)
Proje klasöründe:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
```
Bu script modelleri indirir (eksikse), Qdrant'ı başlatır, Python ortamını kurar, bilgi tabanını
yükler ve örnek bir analiz çalıştırır. Adımları tek tek yapmak istersen 3.2'ye geç.

### 3.2 Adım adım

**1) Modelleri indir** (internet gerekir, bir kere):
```powershell
ollama pull llama3.2:3b
ollama pull nomic-embed-text
```

**2) Qdrant'ı başlat:**
```powershell
docker run -d --name qdrant -p 6333:6333 -v ${PWD}\qdrant_data:/qdrant/storage qdrant/qdrant
Invoke-RestMethod http://127.0.0.1:6333/healthz      # "healthz check passed" dönmeli
```
(Qdrant imajı da ilk seferde internetten iner. Sonraki çalıştırmalar için `docker start qdrant` yeterli.)

**3) Python ortamı:**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**4) Bilgi tabanını Qdrant'a yükle (embed).** İki yol var:

- **A: Hazır snapshot'tan (önerilen, internetsiz, ~1 dk):**
  ```powershell
  python restore_snapshot.py
  ```
  `snapshot/security_kb.jsonl.gz` içinde önceden embed edilmiş vektörler vardır; yeniden
  hesaplama yapılmaz.

- **B: Sıfırdan embed (CPU'da ~10–30 dk):**
  ```powershell
  python download_kb.py      # sadece kb/raw boşsa ve internet varsa gerekir
  python ingest.py
  ```
  `ingest.py`, `kb/curated`, `kb/raw/cwe` ve `kb/raw/owasp` altındaki her şeyi chunk'lara böler,
  `nomic-embed-text` ile embed eder ve `security_kb` koleksiyonuna yazar.

**5) Analiz:**
```powershell
python analyze.py examples\python_flask_tools.py
```

---

## 4. Kurulum: Ubuntu / WSL

WSL'de Ollama ve Docker'ın **WSL içinde** çalıştığı varsayılır.

```bash
# Ollama (yoksa)
curl -fsSL https://ollama.com/install.sh | sh
ollama serve &            # servis olarak çalışmıyorsa

# Tek komutla kurulum
bash setup.sh
```
veya adım adım:
```bash
ollama pull llama3.2:3b && ollama pull nomic-embed-text
docker run -d --name qdrant -p 6333:6333 -v "$PWD/qdrant_data:/qdrant/storage" qdrant/qdrant
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python restore_snapshot.py          # veya: python ingest.py
python analyze.py examples/c_buffer_overflow.c
```

> **Not:** Ollama Windows'ta, script WSL'de çalışıyorsa WSL'den Windows'taki `localhost`'a
> erişilemeyebilir. Bu durumda Windows IP'sini ver:
> `export OLLAMA_URL=http://$(ip route | awk '/default/ {print $3}'):11434`
> (ve Windows'ta Ollama'yı `OLLAMA_HOST=0.0.0.0` ile başlat.)

---

## 5. Kullanım

```bash
python analyze.py dosya.c                     # tek dosya
python analyze.py proje_klasoru/              # klasördeki tüm kaynak dosyalar
python analyze.py dosya.php --model llama3.1:8b
python analyze.py dosya.java --json           # ekrana JSON
python analyze.py dosya.c --no-verify         # doğrulama adımını atla (daha hızlı)
type dosya.c | python analyze.py -            # stdin (Linux: cat dosya.c | ...)
```
Her rapor `reports/<dosya>.md` ve `reports/<dosya>.json` olarak da kaydedilir.

### Ayarlar (ortam değişkenleri)

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `CHAT_MODEL` | `llama3.2:3b` | Analiz modeli |
| `EMBED_MODEL` | `nomic-embed-text` | Embedding modeli (snapshot ile aynı olmalı) |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama adresi |
| `QDRANT_URL` | `http://127.0.0.1:6333` | Qdrant adresi |
| `NUM_CTX` | `8192` | Bağlam penceresi (token) |
| `TOP_K` | `6` | Kod sorgusu başına getirilen bilgi parçası |

PowerShell: `$env:CHAT_MODEL = "llama3.1:8b"`  ·  Bash: `export CHAT_MODEL=llama3.1:8b`

---

## 6. Open WebUI'ye bağlama

Open WebUI Docker'da çalışıyorsa SecureCode-RAG, model listesinde ayrı bir model olarak görünür.

1. Open WebUI → **Admin Panel → Functions → + (Create)**
2. `openwebui_pipe.py` dosyasının **tüm içeriğini** yapıştır → **Save** → fonksiyonu **aktif et**.
3. Fonksiyonun **⚙️ Valves** ayarlarını kontrol et:
   - `OLLAMA_URL`: `http://host.docker.internal:11434`
   - `QDRANT_URL`: `http://host.docker.internal:6333`
   - `CHAT_MODEL`: `llama3.2:3b`

   (Linux'ta Open WebUI konteynerini `--add-host=host.docker.internal:host-gateway` ile
   başlatmak gerekir. Open WebUI ile Qdrant aynı Docker ağındaysa `http://qdrant:6333` de olur.)
4. Yeni sohbette model olarak **SecureCode-RAG**'i seç.
5. Kodu ```` ``` ```` bloğu içinde yapıştır (dil etiketiyle, ör. ```` ```c ````). Rapor sohbette çıkar.
   Kod yerine düz bir soru yazarsan ("SSRF nasıl önlenir?"), bilgi tabanına dayalı cevap verir.

---

## 7. Örnek çalıştırma

`examples/` klasöründe bilinçli olarak açık bırakılmış test dosyaları var:

| Dosya | İçerdiği açıklar |
|---|---|
| `c_buffer_overflow.c` | Paketten gelen uzunlukla `memcpy` (CWE-120/787), off-by-one yazma, format string (CWE-134), döngüde sınır dışı okuma |
| `python_flask_tools.py` | Komut enjeksiyonu (CWE-78), SQL enjeksiyonu (CWE-89), path traversal (CWE-22), debug modu |
| `php_login.php` | SQLi, XSS, cookie ile yetkilendirme (CWE-565/639), dosya dahil etme (CWE-98), MD5 parola, gömülü DB parolası |
| `java_order_service.java` | Güvensiz deserialization (CWE-502), integer overflow (CWE-190), SQLi, XSS, stack trace sızıntısı |
| `python_safe_example.py` | Güvenli yazılmış kod (yanlış alarm testi) |

```powershell
python analyze.py examples\python_flask_tools.py
```

Gerçek çıktı (`llama3.2:3b`, yalnızca CPU). Aynı rapor `reports/python_flask_tools.md`
dosyasına da kaydedilir:

````markdown
# Güvenlik Analizi: `python_flask_tools.py`
**Dil:** python  |  **Model:** llama3.2:3b  |  **Bulgu:** 3

## 1. 🟥 Shell command execution (CWE-78, critical)
- **Satır:** 14
- **Güven:** desen tabanlı tespit (model veri akışını doğrulayamadı)
- **Neden açık:** High-confidence dangerous pattern: shell command execution in `out = os.popen("ping -c 1 " + host).read()`. The model could not confirm the data flow; review it manually.
- **Güvenli kod örneği:**
```
subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, check=True)
# + validate host first, e.g. ipaddress.ip_address(host)
```

## 2. 🟧 SQL Injection Vulnerability (CWE-89, high)
- **Satır:** 22
- **Neden açık:** The line uses string formatting to build an SQL query with user-input data, making it vulnerable to SQL injection attacks. The `uid` variable is derived from an untrusted source (request.args.get()) and is directly concatenated into the SQL query without proper parameterization or escaping.
- **Güvenli kod örneği:**
```
cur.execute("SELECT name FROM users WHERE id = ?", (uid,))
```

## 3. 🟧 Path Traversal Vulnerability (CWE-22, high)
- **Satır:** 29
- **Neden açık:** The os.path.join function is used to join the REPORT_DIR path with the user-provided filename. This can lead to path traversal attacks if the filename contains ../ sequences.
- **Nasıl tetiklenir:** user-provided filename
- **Güvenli kod örneği:**
```
base = os.path.realpath(REPORT_DIR)
p = os.path.realpath(os.path.join(base, name))
if not p.startswith(base + os.sep): abort(403)
```

## Modelin güvenli bulduğu tarayıcı uyarıları
- Satır 33: debug mode enabled (CWE-489) — `app.run(debug=True)`

## Kullanılan bilgi tabanı kaynakları
- 02 injection / Path traversal and file inclusion (CWE-22, CWE-23, CWE-98)
- CWE-36 Absolute Path Traversal
- 02 injection / OS command injection (CWE-78, CWE-77)
- CWE-489 Active Debug Code
- CWE-89 Improper Neutralization of Special Elements used in an SQL Command
- CWE-22 Improper Limitation of a Pathname to a Restricted Directory
- 02 injection / SQL injection (CWE-89)
- CWE-78 Improper Neutralization of Special Elements used in an OS Command
````

### Örnek dosyalarda ölçülen sonuç (`llama3.2:3b`)

| Dosya | Yerleştirilen açık | Bulunan | Yanlış alarm |
|---|---|---|---|
| `php_login.php` | 6 | 6 | 0 |
| `java_order_service.java` | 5 | 4 (integer overflow kaçtı) | 0 |
| `python_flask_tools.py` | 4 | 3 (debug modu düşük önemli uyarı olarak kaldı) | 0 |
| `c_buffer_overflow.c` | 4 | 3 (döngüdeki sınır dışı okuma kaçtı) | 0 |
| `python_safe_example.py` | 0 | 0 | 0 |

Model sıcaklığı düşük tutulsa da küçük modellerde sonuçlar çalıştırmadan çalıştırmaya ±1 bulgu
değişebilir. Kurulumdan sonra aynı test internet bağlantısı kapalıyken de çalıştırılmış ve aynı
sonuçları vermiştir.

Mantık hatası türündeki açıklar (integer overflow gibi) için daha büyük model denenebilir:
`python analyze.py examples --model llama3.1:8b`

---

## 8. Proje yapısı

```
rag/
├── HOW_TO.md                 bu doküman
├── README.md                 grup bilgileri, özet
├── LICENSE                   MIT
├── requirements.txt          requests
├── setup.ps1 / setup.sh      tek komutla kurulum (Windows / Ubuntu-WSL)
├── download_kb.py            CWE + OWASP kaynaklarını indirir
├── ingest.py                 chunk'la → embed et → Qdrant'a yaz
├── analyze.py                CLI analiz aracı
├── export_snapshot.py        Qdrant → snapshot/security_kb.jsonl.gz
├── restore_snapshot.py       snapshot → Qdrant (internetsiz)
├── openwebui_pipe.py         Open WebUI Function (tek dosya, otomatik üretilir)
├── securecode/
│   ├── config.py             ayarlar
│   ├── clients.py            Ollama + Qdrant REST istemcileri
│   ├── kb_parse.py           CWE XML ve Markdown chunk'lama
│   ├── sinks.py              dil tespiti + tehlikeli desen kuralları
│   └── analyzer.py           retrieval + prompt + rapor
├── kb/
│   ├── curated/              elle hazırlanmış zafiyet desen kartları
│   └── raw/                  CWE XML ve OWASP cheat sheet'leri
├── snapshot/                 önceden embed edilmiş bilgi tabanı
├── examples/                 test dosyaları
└── tools/                    build_pipe.py, make_zip.py
```

---

## 9. Sorun giderme

| Belirti | Çözüm |
|---|---|
| `Ollama'ya bağlanılamadı` | Ollama açık mı? `ollama list` çalışıyor mu? |
| `Model bulunamadı. Çalıştır: ollama pull ...` | Yazan komutu çalıştır. |
| `Qdrant'a bağlanılamadı` | `docker start qdrant`, sonra `Invoke-RestMethod http://127.0.0.1:6333/healthz` |
| `'security_kb' koleksiyonu yok` | `python restore_snapshot.py` veya `python ingest.py` |
| Analiz çok yavaş | Normal: CPU'da 3B model dosya başına ~1–3 dk sürebilir. `NUM_CTX=4096` ile hızlanır. |
| Open WebUI'de bağlantı hatası | Valves'ta `host.docker.internal` adreslerini kontrol et. |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope Process Bypass` |

---

## 10. Bilgi tabanını genişletme

`kb/curated/` altına aynı biçimde yeni bir `.md` dosyası ekle (her `##` başlığı bir chunk olur,
başlıkta `CWE-xxx` geçmesi önerilir). Sonra:
```bash
python ingest.py && python export_snapshot.py
```
`securecode/` altındaki kodu değiştirirsen Open WebUI dosyasını yeniden üret:
`python tools/build_pipe.py`
