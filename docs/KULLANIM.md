# Crypton Mail Analyzer — Kullanım Kılavuzu

Crypton Mail Analyzer, şüpheli e-postaları (.eml ve .msg) **bilgisayarınızda, çevrimdışı** inceleyen bir Windows uygulamasıdır. Gönderici kimliğini, Received zincirini, linkleri ve ekleri denetler; ağırlıklı gerekçelerle bir risk kararı verir ve olay kaydı için IOC listesi ile rapor üretir.

## Kurulum

Kurulum gerekmez. `CryptonMailAnalyzer.exe` dosyasını istediğiniz klasöre koyup çalıştırın (Windows 10/11, x64). .NET ayrıca kurulmaz; uygulamanın içindedir.

İndirdiğiniz dosyanın bütünlüğünü `SHA256SUMS.txt` ile doğrulayabilirsiniz:

```powershell
Get-FileHash .\CryptonMailAnalyzer.exe -Algorithm SHA256
```

## Kullanım

1. Outlook'tan e-postayı **.msg** olarak kaydedin (sürükleyip masaüstüne bırakmak yeterli) veya web postasından **.eml / "orijinali indir"** seçeneğiyle indirin.
2. Dosyayı sol taraftaki alana **sürükleyip bırakın** ya da **Aç…** (Ctrl+O) düğmesini kullanın. Birden fazla dosya aynı anda açılabilir.
3. Sağ taraftaki sekmeler:
   - **Özet:** Karar (Yüksek / Orta / Düşük / Bulgu yok), puan ve ağırlıklı gerekçeler. Ekli iletiler varsa buradan ayrı analizlerini açabilirsiniz. Dosya aktarım servisi bildirimlerinde (WeTransfer, Dropbox, Google Drive vb.) şirket kullanıcısının dış bir adrese dosya gönderdiği anlaşılırsa **olası veri sızdırma (DLP)** uyarısı gösterilir; bu bir oltalama göstergesi değildir.
   - **İtibar:** İsteğe bağlı çevrimiçi itibar sonuçları. Sorgu, e-posta başlığında karar rozetinin solundaki **İtibar sorgula** düğmesiyle yapılır (çevrimiçi sorgu kapalıysa veya API anahtarı yoksa düğme pasiftir).
   - **Gönderici:** From, görünen ad, Reply-To, Return-Path; SPF / DKIM / DMARC sonuçları ve gönderici bulguları.
   - **Received zinciri:** İletinin geçtiği sunucular, gönderenden alıcıya sıralı; zaman, IP ve gecikmeler.
   - **Linkler:** Görünen metin ile gerçek hedef yan yana; bulgular sarı renkte.
   - **Ekler:** Boyut, bildirilen ve gerçek tür, SHA-256 / SHA-1 / MD5, arşiv içeriği, makro ve PDF eylemleri.
   - **Başlıklar:** Ham başlıklar ve gövdenin düz metin hali.
   - **IOC:** Göstergeler; zararsız (hxxp, [.]) veya ham kopyalama, CSV ve Markdown rapor.
4. Soldaki liste yalnızca bu oturum içindir; uygulama kapanınca silinir. Pencereyi kapatmak uygulamayı tamamen sonlandırır.

## Ayarlar

- **Şirket alan adları:** Örn. `firma.com.tr`. Benzer alan adı (crypt0n, rn→m, Kiril harf), görünen ad sahteciliği ve "dışarıdan gelip içeriden gibi görünen" denetimleri bu listeye göre yapılır. Liste boşsa bu denetimler çalışmaz.
- **Çevrimiçi itibar sorguları:** Varsayılan olarak **kapalıdır**. Açsanız bile sorgu yalnızca **İtibar sorgula** düğmesine basıp onay verdiğinizde yapılır.
- **API anahtarları:** abuse.ch Auth-Key (URLhaus + MalwareBazaar, ücretsiz: https://auth.abuse.ch/), VirusTotal ve AbuseIPDB. Anahtarlar `settings.json` içinde **Windows DPAPI (CurrentUser)** ile şifrelenmiş olarak saklanır; yalnızca aynı Windows kullanıcı hesabı çözebilir. Başka bir bilgisayara/kullanıcıya kopyalanan ayar dosyasındaki anahtarlar çalışmaz, yeniden girilmelidir.
- **Veri klasörü:** `%APPDATA%\CryptonMailAnalyzer`. `CRYPTON_MA_DATA_DIR` ortam değişkeni ile değiştirilebilir (testler için).

## Ne yapılır, ne yapılmaz

- Linkler **hiçbir zaman** açılmaz veya ziyaret edilmez.
- Ekler **çalıştırılmaz**, açılmaz, geçici klasöre yazılmaz; yalnızca bellekte incelenir. **Eki kaydet** yalnızca açık onayınızla, dosya adına `.bin` eklenerek yazar.
- HTML gövde tarayıcıda gösterilmez; script çalışmaz, uzak resimler yüklenmez. Yalnızca düz metin görünümü vardır.
- Telemetri yoktur. E-posta içeriği günlüğe yazılmaz; yalnızca sizin dışa aktardığınız dosyalar oluşur.
- Çevrimiçi sorguda yalnızca **karma, URL, alan adı ve IP** gönderilir. E-posta adresleri, özel (iç ağ) IP'ler ve şirket alan adları gönderilmez. Bir analizde en fazla 60 sorgu yapılır; hız sınırına (HTTP 429) ulaşılınca durulur ve bu açıkça gösterilir.

## Sınırlar (lütfen okuyun)

- **"Bulgu yok" güvenli demek değildir.** Uygulama bilinen göstergeleri sezgisel olarak arar. Yeni, hedefli veya iyi hazırlanmış saldırılar hiçbir gösterge üretmeyebilir. Karar bir yardımcıdır; son değerlendirme analiste aittir.
- **SPF / DKIM / DMARC sonuçları alıcı sunucunun raporudur.** Uygulama DNS sorgusu yapmaz ve DKIM imzasını yerelde yeniden doğrulamaz. Authentication-Results başlıkları, iletiyi ileten başka bir sunucu tarafından da eklenmiş olabilir; en güvenilir olanı kendi posta sunucunuzun eklediğidir.
- Received zincirinin üst (gönderen tarafı) adımları sahte olabilir; yalnızca kendi sunucularınızın eklediği adımlara güvenin.
- Kayıtlı alan adı tahmini Public Suffix List kullanmaz; yaygın ikinci düzey uzantılar (com.tr, co.uk …) dışında hatalı gruplama olabilir.
- Benzer alan adı tespiti tam bir Unicode confusables tablosu değildir; yaygın Kiril/Yunan ve rakam/harf benzerliklerini kapsar.
- ZIP dışındaki arşivler (RAR, 7z, GZIP, CAB) yalnızca tanınır, içerikleri listelenmez. Şifreli ZIP'lerin dosya adları görünür ama içerik incelenemez. İç içe arşivlerin içine inilmez.
- Office makro tespiti yapısal işarete dayanır (OOXML'de `vbaProject.bin`, eski OLE belgelerde `_VBA_PROJECT` / `Macros` akış adı). Makro kodu analiz edilmez. PDF denetimi anahtar kelime aramasıdır; sıkıştırılmış nesne akışlarının içindeki eylemler gözden kaçabilir.
- İç içe ileti derinliği 3 ile sınırlıdır. Dosya boyutu sınırı 50 MB'tır.
- .msg desteği MsgReader kütüphanesine dayanır. Gerçek Outlook .msg örnekleriyle otomatik test yapılmamıştır (kütüphane .msg üretemediği için). .msg'de başlıklar yalnızca Outlook "internet başlıklarını" saklamışsa görünür; iç ağda (Exchange içi) gönderilmiş iletilerde Received / Authentication-Results bulunmayabilir.
- Çevrimiçi sağlayıcılarda "Kayıt yok", göstergenin temiz olduğu anlamına gelmez.

## Sorun giderme

- **"Dosya açılamadı"**: Dosya bozuk, 50 MB'tan büyük veya .eml/.msg değil.
- **İtibar sorgusu "API anahtarı geçersiz"**: Ayarlar'dan anahtarı yeniden girin. abuse.ch anahtarı için hesabınızda Auth-Key oluşturulmuş olmalıdır.
- **"Hız sınırı"**: Ücretsiz planların dakikalık/günlük sınırı vardır (ör. VirusTotal dakikada 4 istek). Bir süre bekleyip tekrar deneyin.
