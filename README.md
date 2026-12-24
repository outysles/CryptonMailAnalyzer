<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton Mail Analyzer" width="100%">
</p>

# Crypton Mail Analyzer

> Şüpheli .eml / .msg e-postaları için çevrimdışı triyaj

Crypton Mail Analyzer, şüpheli e-postaları hiçbir linke tıklamadan ve eki çalıştırmadan inceler; gönderici, Received zinciri, link, ek ve içerik bulgularından ağırlıklı bir risk kararı ve IOC listesi üretir. "Güvenli" demez, gerekçeli karar verir.

## Öne çıkanlar

- **Gönderici:** SPF / DKIM / DMARC sonuçları, From / Reply-To / Return-Path uyumsuzluğu, benzer alan adı (homoglif, punycode)
- **Received zinciri:** adımlar, IP'ler, zaman tutarsızlıkları
- **Linkler (ziyaret edilmez):** görünen metin ≠ hedef, IP adresli link, kısaltıcı, giriş yolu, javascript:/data: linkleri
- **Ekler (çalıştırılmaz):** hash, gerçek tür, riskli uzantı, Office makro işareti, PDF JavaScript, ZIP içeriği
- **Sosyal mühendislik kalıpları** (Türkçe + İngilizce), iç içe ve gövdeye iletilmiş iletilerin ayrı analizi, DLP uyarısı
- **IOC dışa aktarma** (etkisiz veya ham), Markdown rapor; isteğe bağlı itibar sorgusu (varsayılan kapalı)

## Güvenlik ve sınırlar

- Linkler açılmaz; HTML gövde işlenmez, yalnızca düz metin gösterilir
- Ekler yalnızca bellekte incelenir, çalıştırılmaz
- Ağ erişimi yalnızca itibar sorgusunu siz başlatırsanız; e-posta adresleri ve özel IP'ler gönderilmez
- API anahtarları DPAPI (CurrentUser) ile şifreli saklanır

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonMailAnalyzer.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
