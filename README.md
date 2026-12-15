# Crypton Mail Analyzer

> Şüpheli .eml / .msg dosyalarını çevrimdışı inceleyen Windows masaüstü triyaj aracı.

![Crypton Mail Analyzer](docs/hero.jpg)

Gönderici kimliği, Received zinciri, linkler ve ekleri **hiçbir linke tıklamadan / eki çalıştırmadan** analiz eder; Yüksek / Orta / Düşük karar ve IOC dışa aktarımı verir. “Güvenli” demez.

## Öne çıkanlar

- SPF / DKIM / DMARC (Authentication-Results), From / Reply-To uyumsuzluğu, benzer alan adı
- Link analizi (punycode, kısaltıcı, kimlik bilgisi yolu…) — linkler ziyaret edilmez
- Ekler: hash, gerçek tür, makro/PDF JS, ZIP içeriği — çalıştırılmaz
- İç içe eml/msg (derinlik sınırlı)
- İsteğe bağlı itibar API’leri (varsayılan kapalı): URLhaus, MalwareBazaar, VT, AbuseIPDB

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonMailAnalyzer.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)
