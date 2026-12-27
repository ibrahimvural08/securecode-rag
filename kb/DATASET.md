# Veri seti raporu

Bu dosyayı `tools/build_dataset.py` üretir; elle düzenlemeyin.

- **Kod örneği:** 7668
- **Zafiyetli + düzeltilmiş çift:** 6130 (%79)
- **Farklı CWE:** 427
- **Farklı gerçek CVE:** 3614
- **Dil:** 11

## Kaynaklar

| Kaynak | Aday | Alınan | Lisans |
|---|---:|---:|---|
| GitHub CodeQL sorgu belgeleri | 799 | 730 | MIT |
| MITRE CWE örnek kodları | 846 | 506 | CWE Terms of Use |
| Find Security Bugs (Java) | 153 | 134 | LGPL-3.0 |
| Psalm taint belgeleri (PHP) | 27 | 27 | MIT |
| gosec örnekleri (Go) | 689 | 422 | Apache-2.0 |
| SecureCodePairs | 357 | 328 | MIT |
| CVEfixes (gerçek CVE düzeltme commit'leri) | 9564 | 5097 | Apache-2.0 / CC BY 4.0; kod kendi projesinin lisansında |
| CyberNative DPO v1 (yapay üretim, süzülmüş) | 1620 | 424 | Apache-2.0 |

Aday: kaynağın kendi ön süzgecinden geçip ortak süzgece giren kayıt sayısı.

## Diller

| Dil | Örnek |
|---|---:|
| c | 1511 |
| php | 1143 |
| javascript | 1012 |
| java | 946 |
| go | 838 |
| python | 783 |
| cpp | 621 |
| ruby | 458 |
| csharp | 207 |
| rust | 116 |
| shell | 33 |

## En sık 30 CWE

| CWE | Ad | Örnek |
|---|---|---:|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 552 |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 390 |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 378 |
| CWE-20 | Improper Input Validation | 280 |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 233 |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 205 |
| CWE-190 | Integer Overflow or Wraparound | 183 |
| CWE-502 | Deserialization of Untrusted Data | 176 |
| CWE-352 | Cross-Site Request Forgery | 175 |
| CWE-787 | Out-of-bounds Write | 168 |
| CWE-125 | Out-of-bounds Read | 160 |
| CWE-476 | NULL Pointer Dereference | 145 |
| CWE-416 | Use After Free | 142 |
| CWE-119 | Improper Restriction of Operations within the Bounds of a Memory Buffer | 135 |
| CWE-601 | URL Redirection to Untrusted Site | 134 |
| CWE-287 | Improper Authentication | 128 |
| CWE-94 | Improper Control of Generation of Code | 125 |
| CWE-400 | Uncontrolled Resource Consumption | 123 |
| CWE-918 | Server-Side Request Forgery | 122 |
| CWE-120 | Buffer Copy without Checking Size of Input | 112 |
| CWE-1321 | Improperly Controlled Modification of Object Prototype Attributes | 97 |
| CWE-862 | Missing Authorization | 86 |
| CWE-95 | Improper Neutralization of Directives in Dynamically Evaluated Code | 83 |
| CWE-295 | Improper Certificate Validation | 82 |
| CWE-1333 | Inefficient Regular Expression Complexity | 81 |
| CWE-611 | Improper Restriction of XML External Entity Reference | 76 |
| CWE-863 | Incorrect Authorization | 76 |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 74 |
| CWE-835 | Loop with Unreachable Exit Condition | 70 |
| CWE-770 | Allocation of Resources Without Limits or Throttling | 64 |

## Elenen kayıtlar

| Neden | Adet |
|---|---:|
| cve: dağınık commit | 2682 |
| cvefixes: dil+CWE kotası dolu | 2017 |
| cvefixes: proje kotası dolu | 1846 |
| dpo: CWE çıkarılamadı | 1825 |
| cve: kod değişikliği yok | 1708 |
| cve: CWE belirsiz | 1595 |
| dpo: düzeltme kanıtlanamadı (yalnız zafiyetli kod alındı) | 1290 |
| dpo: dil+CWE kotası dolu | 1040 |
| dpo: dil kapsam dışı | 845 |
| (bilgi) cve: CWE açıklamadan netleştirildi | 509 |
| cvefixes: tekrar | 430 |
| mitre: tekrar | 323 |
| cve: çok büyük değişiklik | 318 |
| dpo: kodda kanıt yok | 264 |
| gosec: dil+CWE kotası dolu | 251 |
| dpo: tekrar | 156 |
| dpo: bozuk kod | 102 |
| cvefixes: düzeltme yalnızca yorum/boşluk | 87 |
| codeql: CWE yok | 53 |
| cvefixes: kod çok kısa | 52 |
| codeql: tekrar | 43 |
| cve: açıklama yok | 22 |
| codeql: kod çok kısa | 17 |
| findsecbugs: tekrar | 15 |
| securecodepairs: kod çok kısa | 15 |
| mitre: kod çok kısa | 14 |
| cvefixes: kod çok uzun | 14 |
| cvefixes: sıkıştırılmış kod | 14 |
| securecodepairs: CWE geçersiz | 10 |
| mitre: bozuk girinti | 9 |
| gosec: tekrar | 9 |
| gosec: CWE geçersiz | 7 |
| codeql: kod çok uzun | 6 |
| cvefixes: CWE geçersiz | 4 |
| codeql: CWE geçersiz | 3 |
| mitre: düzeltme yalnızca yorum/boşluk | 3 |
| findsecbugs: CWE geçersiz | 3 |
| cvefixes: yapay zekâya talimat içeriyor | 3 |
| securecodepairs: tekrar | 2 |
| findsecbugs: kod çok kısa | 1 |
| securecodepairs: yapay zekâya talimat içeriyor | 1 |
| securecodepairs: test setiyle örtüşüyor | 1 |
