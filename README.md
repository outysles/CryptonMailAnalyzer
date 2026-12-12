# Crypton Mail Analyzer

Şüpheli e-postaları (.eml / .msg) **çevrimdışı** inceleyen Windows masaüstü uygulaması. WPF / MVVM, .NET 10, tek dosya self-contained EXE. Arayüz Türkçedir.

## Özellikler

- **Gönderici:** Authentication-Results / ARC-Authentication-Results / Received-SPF'ten SPF, DKIM, DMARC (sunucunun raporu olarak); From / görünen ad / Reply-To / Return-Path uyumsuzluğu; görünen ad sahteciliği; şirket alan adlarına benzer alan adları (Levenshtein, homoglif iskeleti, punycode, Kiril-Latin karışımı); dışarıdan gelip içeriden gibi görünen gönderici.
- **Received zinciri:** Sıralı adımlar, zaman, IP, gecikme; zamanın geriye gitmesi, uzun gecikme, özel/genel IP tuhaflıkları.
- **Linkler:** HTML (MimeKit tokenizer, DTD/script yok), düz metin ve metin tabanlı eklerden; görünen ≠ gerçek alan, IP host, punycode, kısaltıcı, şüpheli TLD, benzer alan, kimlik bilgisi yolu, data:/javascript:, yönlendirme parametreleri, `@` ile gizlenmiş host. Linkler asla ziyaret edilmez.
- **Ekler:** SHA-256 / SHA-1 / MD5, sihirli baytlarla gerçek tür, çift uzantı, RTLO, riskli türler, Office makroları (OOXML `vbaProject.bin`, OLE VBA akışı), uzak şablon, PDF `/JavaScript /OpenAction /Launch /EmbeddedFile`, ZIP içeriği (açmadan, şifreli girdi tespiti). Ekler çalıştırılmaz veya diske açılmaz.
- **İç içe iletiler:** Ekli eml/msg derinlik sınırıyla (3) özyinelemeli analiz.
- **Karar:** Yüksek / Orta / Düşük / Bulgu yok, ağırlıklı gerekçeler. "Güvenli" denmez.
- **IOC:** Zararsızlaştırılmış (hxxp, [.]) ve ham kopyalama, CSV (formül enjeksiyonuna karşı korumalı), Markdown olay raporu.
- **Çevrimiçi itibar (varsayılan kapalı):** URLhaus, MalwareBazaar (abuse.ch Auth-Key), VirusTotal v3, AbuseIPDB. Yalnızca IOC gönderilir. Anahtarlar DPAPI (CurrentUser) ile şifreli.

## Yapı

```
src/Crypton.Mail            Çekirdek: ayrıştırma (MimeKit, MsgReader), analiz, dışa aktarma, itibar, ayarlar
src/CryptonMailAnalyzer     WPF arayüzü (Theme, Mvvm, Services, ViewModels)
tests/Crypton.Mail.Tests    xUnit testleri (kodla üretilen sentetik örnekler, sahte HttpMessageHandler)
assets/                     logo.svg, app.ico, make-icon.ps1
docs/KULLANIM.md            Kullanım kılavuzu ve sınırlar
```

## Derleme

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1          # test + dist\CryptonMailAnalyzer.exe
powershell -ExecutionPolicy Bypass -File .\release.ps1 "Not"  # derle, gönder, GitHub sürümü oluştur
```

`build.ps1`, `%LOCALAPPDATA%\Microsoft\dotnet` altındaki .NET 10 SDK'yı PATH'in başına ekler.

Testler `CRYPTON_MA_DATA_DIR` ile geçici bir veri klasörü kullanır. Ayrıntılar ve sınırlar için [docs/KULLANIM.md](docs/KULLANIM.md).
