using Crypton.Mail.Analysis;
using Crypton.Mail.Model;
using Crypton.Mail.Parsing;

namespace Crypton.Mail.Tests;

public class ForwardTests
{
    private static readonly AnalyzerOptions Opt = new() { CompanyDomains = Samples.Company };

    private const string ForwardBody = """
        Merhaba, bu maili aldım, kontrol eder misiniz?

        Ayşe

        Kimden: Crypton BT Destek <destek@crypt0n.com.tr>
        Gönderildi: 7 Aralık 2026 Pazartesi 09:12
        Kime: ayse@crypton.com.tr
        Konu: Hesabınız askıya alınacak

        Değerli kullanıcı, şifrenizi 24 saat içinde doğrulamazsanız hesabınız askıya alınacaktır.
        Hemen giriş yapın: http://crypton-login.example.net/verify?email=ayse@crypton.com.tr
        """;

    [Fact]
    public void InlineForward_IsFound_AndInnerSenderParsed()
    {
        var mail = MailLoader.Load(Samples.Eml(Samples.CleanHeaders, ForwardBody), false);
        var split = InlineForward.Find(mail);
        Assert.NotNull(split);
        Assert.Equal("destek@crypt0n.com.tr", split!.Inner.FromAddress);
        Assert.Equal("Crypton BT Destek", split.Inner.FromName);
        Assert.Equal("Hesabınız askıya alınacak", split.Inner.Subject);
        Assert.StartsWith("Değerli kullanıcı", split.Inner.TextBody);
        Assert.DoesNotContain("Kimden", split.HeadText);
    }

    [Fact]
    public void ForwardedPhish_FromCleanInternalForwarder_IsHighRisk()
    {
        var r = MailAnalyzer.AnalyzeBytes(Samples.Eml(Samples.CleanHeaders, ForwardBody), "fwd.eml", false, Opt);
        Assert.Equal(Verdict.Yuksek, r.Verdict);
        Assert.Single(r.Nested);
        Assert.Contains(r.Findings, f => f.Text.StartsWith("[İletilen ileti]") && f.Text.Contains("crypt0n.com.tr"));
        Assert.Contains(r.Links, l => l.Url.Contains("crypton-login.example.net"));
        Assert.DoesNotContain(r.Nested[0].Findings, f => f.Text.Contains("Kimlik doğrulama başlığı"));
    }

    [Fact]
    public void EnglishOutlookForward_WithMailtoSender_IsFound()
    {
        var body = "FYI\n\n-----Original Message-----\nFrom: Bank Support [mailto:support@secure-bank.example]\nSent: Monday, December 7, 2026 9:12 AM\nTo: ali@crypton.com.tr\nSubject: Verify\n\nPlease verify your password.";
        var split = InlineForward.Find(new ParsedMail { TextBody = body });
        Assert.Equal("support@secure-bank.example", split!.Inner.FromAddress);
        Assert.Equal("Bank Support", split.Inner.FromName);
    }

    [Fact]
    public void PlainMail_HasNoForward()
    {
        Assert.Null(InlineForward.Find(new ParsedMail { TextBody = "Kimden: geldiğini bilmiyorum.\nNasılsın?" }));
    }

    [Fact]
    public void GiftCardLure_IsFlaggedByContent()
    {
        var text = "Tüm çalışanlarımıza 8.000 TL tutarında A-101 alışveriş kodu tanımlanacaktır. Destek fonundan karşılanacak sanal kart SMS ile iletilecek; kullanılmayan bakiyeler iptal edilecektir.";
        var f = ContentAnalyzer.Check(text).ToList();
        Assert.Contains(f, x => x.Text.StartsWith("Hediye"));
        Assert.True(f.Sum(x => x.Score) >= 25);
    }
}
