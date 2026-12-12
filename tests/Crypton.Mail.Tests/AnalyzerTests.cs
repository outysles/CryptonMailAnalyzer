using System.Net;
using System.Text;
using Crypton.Mail.Analysis;
using Crypton.Mail.Export;
using Crypton.Mail.Model;
using Crypton.Mail.Parsing;
using Crypton.Mail.Reputation;
using Crypton.Mail.Storage;

namespace Crypton.Mail.Tests;

public class AnalyzerTests
{
    private static readonly AnalyzerOptions Opt = new() { CompanyDomains = Samples.Company };

    private static AnalysisResult Run(string eml) => MailAnalyzer.AnalyzeBytes(Samples.Eml(eml, ""), "test.eml", false, Opt);
    private static AnalysisResult Run(string headers, string body) => MailAnalyzer.AnalyzeBytes(Samples.Eml(headers, body), "test.eml", false, Opt);

    [Fact]
    public void CleanMail_HasNoFindings_AndNeverSaysSafe()
    {
        var r = Run(Samples.CleanHeaders, "Merhaba, notlar ektedir.");
        Assert.Equal(Verdict.BulguYok, r.Verdict);
        Assert.DoesNotContain(r.Findings, f => f.Score > 0);
        Assert.Contains("Bilinen risk göstergesi bulunamadı", r.VerdictExplanation);
        Assert.DoesNotContain("güvenli", r.VerdictExplanation, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, r.Hops.Count);
        Assert.Equal("laptop", r.Hops[0].From); // gönderenden alıcıya sıralı
    }

    [Fact]
    public void AuthResults_ParsedWithComments_AndArcAndReceivedSpf()
    {
        var mail = new ParsedMail();
        mail.Headers.Add(new("Authentication-Results", "mx.google.com; dkim=fail (body hash did not verify) header.i=@evil.example header.s=s1; spf=softfail (google.com: domain of x@evil.example does not designate 1.2.3.4) smtp.mailfrom=x@evil.example; dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=crypton.com.tr"));
        mail.Headers.Add(new("ARC-Authentication-Results", "i=1; mx.microsoft.com 1; spf=pass smtp.mailfrom=a.example; dkim=none"));
        mail.Headers.Add(new("Received-SPF", "Fail (protection.outlook.com: domain of b.example does not designate 5.6.7.8) receiver=x; client-ip=5.6.7.8; envelope-from=\"z@b.example\""));
        var list = AuthResultsParser.Parse(mail);
        Assert.Contains(list, a => a.Method == "DKIM" && a.Status == AuthStatus.Fail && a.Domain == "evil.example");
        Assert.Contains(list, a => a.Method == "SPF" && a.Status == AuthStatus.SoftFail && a.Source == "Authentication-Results");
        Assert.Contains(list, a => a.Method == "DMARC" && a.Status == AuthStatus.Fail && a.Domain == "crypton.com.tr");
        Assert.Contains(list, a => a.Source == "ARC-Authentication-Results" && a.Method == "SPF" && a.Status == AuthStatus.Pass);
        Assert.Contains(list, a => a.Source == "Received-SPF" && a.Status == AuthStatus.Fail && a.Domain == "b.example");
    }

    [Fact]
    public void ExternalPretendingInternal_DmarcFail_IsHighRisk()
    {
        var r = Run("""
            Authentication-Results: mx.crypton.com.tr; spf=fail smtp.mailfrom=crypton.com.tr; dkim=none; dmarc=fail header.from=crypton.com.tr
            From: CEO <ceo@crypton.com.tr>
            Reply-To: ceo.private@gmail.com
            Subject: Acil havale
            """);
        Assert.Contains(r.Findings, f => f.Text.Contains("DMARC = fail"));
        Assert.Contains(r.Findings, f => f.Text.Contains("dışarıdan içeriyi taklit"));
        Assert.Contains(r.Findings, f => f.Text.Contains("Reply-To farklı"));
        Assert.Equal(Verdict.Yuksek, r.Verdict);
    }

    [Fact]
    public void FromReplyToMismatch_AndDisplayNameSpoofing()
    {
        var r = Run("""
            From: "destek@crypton.com.tr" <random123@gmail.com>
            Reply-To: collector@other.example
            Return-Path: <bounce@mailer.example>
            Subject: Hesabiniz
            """);
        Assert.Contains(r.Findings, f => f.Text.Contains("Görünen ad başka bir e-posta adresi"));
        Assert.Contains(r.Findings, f => f.Text.Contains("Görünen ad şirket adını içeriyor"));
        Assert.Contains(r.Findings, f => f.Text.Contains("Reply-To farklı"));
        Assert.Contains(r.Findings, f => f.Text.Contains("Return-Path"));
    }

    [Theory]
    [InlineData("crypt0n.com.tr")]
    [InlineData("cryptom.com.tr")]
    [InlineData("crypton.co")]
    [InlineData("crypton.com.tr.giris-dogrula.xyz")]
    [InlineData("сrypton.com.tr")] // Kiril 'с'
    public void Lookalike_Detected(string host) => Assert.Equal("crypton.com.tr", DomainTools.LookalikeOf(host, Samples.Company));

    [Theory]
    [InlineData("crypton.com.tr")]
    [InlineData("mail.crypton.com.tr")]
    [InlineData("google.com")]
    public void Lookalike_NotForSameOrUnrelated(string host) => Assert.Null(DomainTools.LookalikeOf(host, Samples.Company));

    [Fact]
    public void Punycode_AndMixedScript()
    {
        var puny = new System.Globalization.IdnMapping().GetAscii("pаypal.com"); // Kiril 'а'
        Assert.True(DomainTools.IsPunycode(puny));
        Assert.True(DomainTools.HasMixedScript(puny));
        Assert.False(DomainTools.HasMixedScript("paypal.com"));
        var r = Run($"From: Pay <a@{puny}>\nSubject: x\n");
        Assert.Contains(r.Findings, f => f.Text.Contains("punycode"));
        Assert.Contains(r.Findings, f => f.Text.Contains("karışık"));
    }

    [Fact]
    public void Html_HrefTextMismatch_AndOtherLinkFlags()
    {
        var html = """
            <html><body>
            <a href="http://198.51.100.7/login">https://www.crypton.com.tr/hesap</a>
            <a href="https://bit.ly/abc">tikla</a>
            <a href="javascript:alert(1)">x</a>
            <a href="https://track.example/r?url=https%3A%2F%2Fevil.top%2Fsignin">kampanya</a>
            <a href="https://crypt0n.com.tr/verify">crypt0n.com.tr</a>
            <img src="https://tracker.example/p.gif">
            </body></html>
            """;
        var headers = Samples.CleanHeaders.Replace("text/plain", "text/html");
        var r = Run(headers, html);
        Assert.Contains(r.Links, l => l.Flags.Contains("görünen ≠ gerçek alan") && l.Host == "198.51.100.7");
        Assert.Contains(r.Links, l => l.Flags.Contains("IP adresi"));
        Assert.Contains(r.Links, l => l.Flags.Contains("kısaltıcı"));
        Assert.Contains(r.Links, l => l.Flags.Contains("script URI"));
        Assert.Contains(r.Links, l => l.Flags.Contains("yönlendirme parametresi"));
        Assert.Contains(r.Links, l => l.Flags.Any(f => f.StartsWith("şirket alanına benzer")));
        Assert.Contains(r.Links, l => l.Source.Contains("<img>"));
        Assert.NotEqual(Verdict.BulguYok, r.Verdict);
    }

    private static readonly AnalyzerOptions Contoso = new() { CompanyDomains = new[] { "contoso.com.tr" } };

    private static AnalysisResult RunContoso(string headers, string body) =>
        MailAnalyzer.AnalyzeBytes(Samples.Eml(headers, body), "test.eml", false, Contoso);

    [Fact]
    public void WeTransferTurkish_OutboundToFreemail_IsDlpFinding()
    {
        var r = RunContoso("""
            From: WeTransfer <noreply@wetransfer.com>
            To: user@contoso.com.tr
            Subject: Dosyalarınız attacker@gmail.com adresine başarıyla gönderildi
            Content-Type: text/plain; charset=utf-8
            """, "Dosyalarınız attacker@gmail.com adresine başarıyla gönderildi.\nhttps://wetransfer.com/account/notifications?email=user%40contoso.com.tr");
        var dlp = Assert.Single(r.Findings, f => f.Area == Area.VeriSizdirma);
        Assert.Equal(30, dlp.Score);
        Assert.Contains("attacker@gmail.com", dlp.Text);
        Assert.Contains("DLP", dlp.Text);
        Assert.Contains("veri sızdırma", r.VerdictExplanation);
        Assert.NotEqual(Verdict.Yuksek, r.Verdict);
    }

    [Fact]
    public void WeTransferEnglish_OutboundToExternal_IsDlpFinding()
    {
        var r = RunContoso("""
            From: WeTransfer <noreply@wetransfer.com>
            To: user@contoso.com.tr
            Subject: Your files were sent successfully
            Content-Type: text/plain
            """, "Your files were sent to partner@fabrikam.example. You sent files to partner@fabrikam.example on Monday.");
        var dlp = Assert.Single(r.Findings, f => f.Area == Area.VeriSizdirma);
        Assert.Equal(20, dlp.Score);
        Assert.Contains("partner@fabrikam.example", dlp.Text);
    }

    [Fact]
    public void InboundSharedWithYou_IsNotDlp()
    {
        var r = RunContoso("""
            From: Dropbox <no-reply@dropbox.com>
            To: user@contoso.com.tr
            Subject: attacker@gmail.com shared "Teklif.pdf" with you
            Content-Type: text/plain
            """, "attacker@gmail.com shared a file with you. Also shared with user@contoso.com.tr.");
        Assert.DoesNotContain(r.Findings, f => f.Area == Area.VeriSizdirma);

        var internalSend = RunContoso("From: noreply@wetransfer.com\nTo: user@contoso.com.tr\nSubject: Dosyalarınız ali@contoso.com.tr adresine gönderildi\n", "");
        Assert.DoesNotContain(internalSend.Findings, f => f.Area == Area.VeriSizdirma);
    }

    [Fact]
    public void SenderDomainAccountLinks_ScoreZero_AndAreDeduped()
    {
        var body = string.Join("\n",
            "https://em8.wetransfer.com/account/notifications?u=1",
            "https://em8.wetransfer.com/account/opt-out?u=2",
            "https://wetransfer.com/account/login?u=3",
            "https://wetransfer.com/account/sign-in?u=4");
        var r = RunContoso("From: WeTransfer <noreply@wetransfer.com>\nTo: user@contoso.com.tr\nSubject: Bildirim\nContent-Type: text/plain\n", body);
        Assert.Equal(0, r.Findings.Where(f => f.Area == Area.Link).Sum(f => f.Score));
        var info = Assert.Single(r.Findings, f => f.Area == Area.Link);
        Assert.Equal("Bilgi", info.Level);
        Assert.Contains("(2 link)", info.Text);
    }

    [Fact]
    public void SimilarCredentialLinks_OnOtherDomain_CountOnce()
    {
        var body = string.Join("\n", Enumerable.Range(1, 4).Select(i => $"https://portal.fabrikam.example/login?id={i}"));
        var r = RunContoso("From: news@sender.example\nSubject: x\nContent-Type: text/plain\n", body);
        var f = Assert.Single(r.Findings, f => f.Area == Area.Link);
        Assert.Equal(5, f.Score);
        Assert.Contains("(4 link)", f.Text);
    }

    [Fact]
    public void GenericAccountWord_InSettingsPath_DoesNotTrigger()
    {
        var r = RunContoso("From: news@sender.example\nSubject: x\nContent-Type: text/plain\n",
            "https://other.example/account/unsubscribe?email=user%40contoso.com.tr\nhttps://other.example/account/notification-settings");
        Assert.DoesNotContain(r.Findings, f => f.Area == Area.Link);
    }

    [Fact]
    public void CredentialPath_OnLookalikeNonSenderDomain_StillFlagged()
    {
        var r = RunContoso("From: WeTransfer <noreply@wetransfer.com>\nTo: user@contoso.com.tr\nSubject: x\nContent-Type: text/plain\n",
            "https://wetransfer-files.top/signin?email=user%40contoso.com.tr\nhttps://contos0.com.tr/account/verify");
        Assert.Contains(r.Findings, f => f.Area == Area.Link && f.Score == 5 && f.Text.Contains("signin"));
        Assert.Contains(r.Findings, f => f.Area == Area.Link && f.Score == 5 && f.Text.Contains("verify"));
        Assert.Contains(r.Findings, f => f.Text.Contains("şirket alan adı contoso.com.tr ile benzer"));
    }

    [Fact]
    public void PlainTextUrls_Extracted()
    {
        var r = Run(Samples.CleanHeaders, "Bakiniz: https://example.org/a?b=1. Ayrica www.example.net");
        Assert.Contains(r.Links, l => l.Url == "https://example.org/a?b=1");
        Assert.Contains(r.Links, l => l.Url == "http://www.example.net");
    }

    [Fact]
    public void DoubleExtension_AndMagicMismatch()
    {
        var eml = Samples.Multipart("From: a@b.example\nSubject: fatura", "XX",
            "Content-Type: text/plain\n\nfatura ekte",
            Samples.Attachment("fatura.pdf.exe", "application/pdf", Samples.FakePe()),
            Samples.Attachment("resim.jpg", "image/jpeg", Encoding.ASCII.GetBytes("%PDF-1.4 fake")),
            Samples.Attachment("rapor.pdf", "application/pdf", Samples.FakePe()));
        var r = MailAnalyzer.AnalyzeBytes(Encoding.UTF8.GetBytes(eml), "t.eml", false, Opt);
        Assert.Equal(3, r.Attachments.Count);
        var exe = r.Attachments[0];
        Assert.Contains("çift uzantı", exe.Flags);
        Assert.Contains("riskli tür", exe.Flags);
        Assert.Equal(64, exe.Sha256.Length);
        Assert.Equal(40, exe.Sha1.Length);
        Assert.Equal(32, exe.Md5.Length);
        Assert.Contains("tür uyumsuzluğu", r.Attachments[1].Flags);
        Assert.Equal("PDF", r.Attachments[1].DetectedType);
        Assert.Contains("gizli çalıştırılabilir", r.Attachments[2].Flags);
        Assert.Equal(Verdict.Yuksek, r.Verdict);
    }

    [Fact]
    public void Zip_InnerExe_AndEncryptedFlag()
    {
        var zip = Samples.Zip(("belgeler/oku.txt", "merhaba"), ("belgeler/fatura.exe", "MZ fake"));
        var (info, findings) = AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "arsiv.zip", ContentType = "application/zip", Data = zip });
        Assert.Contains("arşivde riskli dosya", info.Flags);
        Assert.Contains(info.InnerFiles, f => f.StartsWith("belgeler/fatura.exe"));
        Assert.Contains(findings, f => f.Score >= 30);

        // Şifreli bayrağı: merkez dizindeki genel amaçlı bayrağın 0. biti
        var enc = (byte[])zip.Clone();
        for (var i = 0; i < enc.Length - 4; i++)
            if (enc[i] == 0x50 && enc[i + 1] == 0x4B && enc[i + 2] == 0x01 && enc[i + 3] == 0x02) enc[i + 8] |= 1;
        var (info2, _) = AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "arsiv.zip", Data = enc });
        Assert.Contains("şifreli arşiv", info2.Flags);
    }

    [Fact]
    public void OfficeMacro_VbaProjectBin_Detected()
    {
        var docm = Samples.Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", "<w/>"), ("word/vbaProject.bin", "fake-vba-marker"));
        var (info, _) = AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "teklif.docm", Data = docm });
        Assert.Contains("VBA makrosu", info.Flags);
        Assert.Contains("makro destekli Office", info.Flags);

        var docx = Samples.Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", "<w/>"));
        var (clean, _) = AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "teklif.docx", Data = docx });
        Assert.Empty(clean.Flags);
    }

    [Fact]
    public void OleVbaStream_Detected()
    {
        var ole = new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.Concat(new byte[100]).Concat(Encoding.Unicode.GetBytes("_VBA_PROJECT")).ToArray();
        var (info, _) = AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "eski.doc", Data = ole });
        Assert.Contains("VBA makrosu", info.Flags);
    }

    [Fact]
    public void Pdf_JavaScript_OpenAction_Launch_EmbeddedFile()
    {
        var pdf = Encoding.ASCII.GetBytes("%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /Names << /EmbeddedFile 3 0 R >> >>\n2 0 obj << /S /JavaScript /JS (app.alert) >>\n4 0 obj << /S /Launch >>\n%%EOF");
        var (info, _) = AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "x.pdf", Data = pdf });
        Assert.Contains("PDF JavaScript", info.Flags);
        Assert.Contains("PDF otomatik eylem", info.Flags);
        Assert.Contains("PDF /Launch", info.Flags);
        Assert.Contains("PDF gömülü dosya", info.Flags);

        var obf = Encoding.ASCII.GetBytes("%PDF-1.7\n<< /S /J#61vaScript >>");
        Assert.Contains("PDF JavaScript", AttachmentAnalyzer.Analyze(new RawAttachment { FileName = "y.pdf", Data = obf }).Info.Flags);
    }

    [Fact]
    public void NestedEml_AnalyzedRecursively_WithDepthLimit()
    {
        var inner = "From: Banka <guvenlik@crypt0n.com.tr>\nSubject: ic ileti\nContent-Type: text/plain\n\nhttp://203.0.113.9/login";
        var middle = Samples.Multipart("From: x@y.example\nSubject: orta", "B2", "Content-Type: text/plain\n\nyonlendirildi", "Content-Type: message/rfc822\nContent-Disposition: attachment; filename=\"ic.eml\"\n\n" + inner);
        var outer = Samples.Multipart("From: a@b.example\nSubject: dis", "B1", "Content-Type: text/plain\n\nbak", "Content-Type: message/rfc822\nContent-Disposition: attachment; filename=\"orta.eml\"\n\n" + middle);
        var r = MailAnalyzer.AnalyzeBytes(Encoding.UTF8.GetBytes(outer), "dis.eml", false, Opt);
        Assert.Single(r.Nested);
        Assert.Single(r.Nested[0].Nested);
        var deepest = r.Nested[0].Nested[0];
        Assert.Equal(2, deepest.Depth);
        Assert.Contains(deepest.Findings, f => f.Text.Contains("benzer"));
        Assert.Contains(r.Findings, f => f.Area == Area.IcIceMesaj);
        Assert.Contains(r.Iocs, i => i.Value == "203.0.113.9" && i.Context.Contains("ekli ileti"));

        var limited = MailAnalyzer.AnalyzeBytes(Encoding.UTF8.GetBytes(outer), "dis.eml", false, new AnalyzerOptions { CompanyDomains = Samples.Company, MaxDepth = 1 });
        Assert.Empty(limited.Nested[0].Nested);
        Assert.Contains(limited.Nested[0].Findings, f => f.Text.Contains("derinlik sınırı"));
    }

    [Fact]
    public void Received_TimeBackwards_AndLongDelay()
    {
        var r = Run("""
            Received: from c.example ([198.51.100.3]) by d.example; Mon, 7 Dec 2026 20:00:00 +0000
            Received: from b.example ([198.51.100.2]) by c.example; Mon, 7 Dec 2026 09:00:00 +0000
            Received: from a.example ([198.51.100.1]) by b.example; Mon, 7 Dec 2026 10:00:00 +0000
            From: x@a.example
            Subject: t
            """);
        Assert.Equal(3, r.Hops.Count);
        Assert.Equal(new[] { "198.51.100.1" }, r.Hops[0].Ips);
        Assert.Contains(r.Findings, f => f.Text.Contains("geriye gidiyor"));
        Assert.Contains(r.Findings, f => f.Text.Contains("uzun gecikme"));
    }

    [Fact]
    public void VerdictScoring_Thresholds()
    {
        AnalysisResult Make(params int[] scores)
        {
            var r = new AnalysisResult { SourceName = "x", Mail = new ParsedMail() };
            foreach (var s in scores) r.Findings.Add(new Finding(Area.Icerik, s, "t"));
            MailAnalyzer.Score(r);
            return r;
        }
        Assert.Equal(Verdict.BulguYok, Make().Verdict);
        Assert.Equal(Verdict.BulguYok, Make(0, 0).Verdict);
        Assert.Equal(Verdict.Dusuk, Make(5, 4).Verdict);
        Assert.Equal(Verdict.Orta, Make(15, 12).Verdict);
        Assert.Equal(Verdict.Yuksek, Make(40).Verdict);
        Assert.Equal(Verdict.Yuksek, Make(20, 20, 20).Verdict);
        Assert.Equal(40, Make(5, 40, 0).Findings[0].Score); // en ağır gerekçe önce
    }

    [Fact]
    public void Defang_AndExports()
    {
        Assert.Equal("hxxps://evil[.]example/a", Ioc.Defang("https://evil.example/a", IocType.Url));
        Assert.Equal("1[.]2[.]3[.]4", Ioc.Defang("1.2.3.4", IocType.Ip));
        Assert.Equal("a[@]b[.]c", Ioc.Defang("a@b.c", IocType.Email));
        var iocs = new[] { new Ioc(IocType.Url, "http://x.example/?a=1,2", "Link"), new Ioc(IocType.Domain, "=cmd.example", "test") };
        var csv = ReportExporter.Csv(iocs);
        Assert.Contains("\"http://x.example/?a=1,2\"", csv);
        Assert.Contains("'=cmd.example", csv); // formül enjeksiyonu engellendi
        Assert.Equal("hxxp://x[.]example/?a=1,2" + Environment.NewLine + "=cmd[.]example", ReportExporter.IocText(iocs, true));

        var r = Run("From: a@evil.example\nReply-To: b@other.example\nSubject: s\nContent-Type: text/plain\n", "https://evil.example/login");
        var md = ReportExporter.Markdown(r);
        Assert.Contains("hxxps://evil[.]example/login", md);
        Assert.DoesNotContain("](https://", md);
        Assert.DoesNotContain("https://evil.example/login", md);
    }

    [Fact]
    public void FileSizeLimit_AndBadMsg()
    {
        Assert.Throws<MailLoadException>(() => MailLoader.Load(new byte[MailLoader.MaxFileSize + 1], false));
        var notMsg = new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 1, 2, 3 };
        Assert.True(MailLoader.LooksLikeMsg(notMsg));
        Assert.Throws<MailLoadException>(() => MailLoader.Load(notMsg, true));
    }

    [Fact]
    public void LegacyCodePages_AreAvailableForMsgBodies()
    {
        Assert.True(MailLoader.IsSupported("x.msg"));
        Assert.Equal(1252, System.Text.Encoding.GetEncoding("Windows-1252").CodePage);
        Assert.Equal(1254, System.Text.Encoding.GetEncoding(1254).CodePage);
    }

    [Fact]
    public void Settings_DataDir_And_DpapiKeys()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cma-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            Environment.SetEnvironmentVariable(SettingsStore.EnvVar, dir);
            var s = new SettingsStore();
            Assert.Equal(dir, s.Root);
            s.Settings.CompanyDomains = SettingsStore.ParseDomains("crypton.com.tr, @Example.ORG\nbad");
            s.SetKey("abusech", "secret-key-123");
            s.Save();
            var raw = File.ReadAllText(s.FilePath);
            Assert.DoesNotContain("secret-key-123", raw);
            var s2 = new SettingsStore();
            Assert.Equal(new[] { "crypton.com.tr", "example.org" }, s2.Settings.CompanyDomains);
            Assert.Equal("secret-key-123", s2.GetKey("abusech"));
        }
        finally
        {
            Environment.SetEnvironmentVariable(SettingsStore.EnvVar, null);
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }
}

public class ReputationTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(HttpRequestMessage Req, string Body)> Requests { get; } = new();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request, request.Content == null ? "" : await request.Content.ReadAsStringAsync(ct)));
            return respond(request);
        }
    }

    private static HttpResponseMessage Json(string json, HttpStatusCode code = HttpStatusCode.OK) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Urlhaus_SendsAuthKey_AndOnlyTheUrl()
    {
        var h = new FakeHandler(_ => Json("""{"query_status":"ok","threat":"malware_download","url_status":"online"}"""));
        var p = new UrlhausProvider(new HttpClient(h), "KEY1");
        var r = await p.LookupAsync(new Ioc(IocType.Url, "http://bad.example/x.exe", ""), default);
        Assert.Equal(RepStatus.Kotu, r.Status);
        var (req, body) = h.Requests.Single();
        Assert.Equal("KEY1", req.Headers.GetValues("Auth-Key").Single());
        Assert.Equal("https://urlhaus-api.abuse.ch/v1/url/", req.RequestUri!.ToString());
        Assert.Equal("url=http%3A%2F%2Fbad.example%2Fx.exe", body);
    }

    [Fact]
    public async Task MalwareBazaar_NotFound_And_RateLimit_And_AuthError()
    {
        var p = new MalwareBazaarProvider(new HttpClient(new FakeHandler(_ => Json("""{"query_status":"hash_not_found"}"""))), "K");
        Assert.Equal(RepStatus.KayitYok, (await p.LookupAsync(new Ioc(IocType.Sha256, new string('a', 64), ""), default)).Status);

        var limited = new MalwareBazaarProvider(new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests))), "K");
        var lr = await limited.LookupAsync(new Ioc(IocType.Sha256, new string('a', 64), ""), default);
        Assert.Equal(RepStatus.Limit, lr.Status);
        Assert.Contains("429", lr.Message);

        var unauth = new MalwareBazaarProvider(new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized))), "K");
        Assert.Contains("anahtarı", (await unauth.LookupAsync(new Ioc(IocType.Md5, new string('b', 32), ""), default)).Message);
    }

    [Fact]
    public async Task VirusTotal_UrlId_Stats_And_404()
    {
        var h = new FakeHandler(req => req.RequestUri!.AbsolutePath.Contains("/domains/")
            ? new HttpResponseMessage(HttpStatusCode.NotFound)
            : Json("""{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":1,"harmless":60,"undetected":10}}}}"""));
        var p = new VirusTotalProvider(new HttpClient(h), "VT");
        var r = await p.LookupAsync(new Ioc(IocType.Url, "http://x.example/", ""), default);
        Assert.Equal(RepStatus.Kotu, r.Status);
        Assert.EndsWith("/urls/" + VirusTotalProvider.UrlId("http://x.example/"), h.Requests[0].Req.RequestUri!.AbsolutePath);
        Assert.DoesNotContain("=", VirusTotalProvider.UrlId("http://x.example/"));
        Assert.Equal("VT", h.Requests[0].Req.Headers.GetValues("x-apikey").Single());
        Assert.Equal(RepStatus.KayitYok, (await p.LookupAsync(new Ioc(IocType.Domain, "x.example", ""), default)).Status);
    }

    [Fact]
    public async Task AbuseIpDb_Score()
    {
        var p = new AbuseIpDbProvider(new HttpClient(new FakeHandler(_ => Json("""{"data":{"abuseConfidenceScore":87,"totalReports":12}}"""))), "A");
        var r = await p.LookupAsync(new Ioc(IocType.Ip, "198.51.100.1", ""), default);
        Assert.Equal(RepStatus.Kotu, r.Status);
        Assert.Contains("%87", r.Message);
    }

    [Fact]
    public async Task Service_SkipsPrivateIps_CompanyDomains_Emails_AndStopsOnRateLimit()
    {
        var h = new FakeHandler(_ => Json("""{"query_status":"no_results"}"""));
        var svc = ReputationService.Create(new HttpClient(h), new ReputationKeys { AbuseCh = "K" });
        var iocs = new[]
        {
            new Ioc(IocType.Ip, "192.168.1.5", ""), new Ioc(IocType.Domain, "mail.crypton.com.tr", ""), new Ioc(IocType.Email, "a@b.example", ""),
            new Ioc(IocType.Domain, "bad.example", ""), new Ioc(IocType.Sha256, new string('c', 64), ""),
        };
        var res = await svc.LookupAllAsync(iocs, Samples.Company, null, default);
        Assert.Equal(2, res.Count);
        Assert.DoesNotContain(h.Requests, r => r.Body.Contains("192.168") || r.Body.Contains("crypton") || r.Body.Contains("%40"));

        var lim = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests));
        var svc2 = ReputationService.Create(new HttpClient(lim), new ReputationKeys { AbuseCh = "K" });
        var res2 = await svc2.LookupAllAsync(iocs, Samples.Company, null, default);
        Assert.Single(res2);
        Assert.Equal(RepStatus.Limit, res2[0].Status);
    }
}
