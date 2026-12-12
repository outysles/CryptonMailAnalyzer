using System.Text.RegularExpressions;
using Crypton.Mail.Model;

namespace Crypton.Mail.Analysis;

/// <summary>
/// Dosya aktarım servislerinin "dosyalarınız X adresine gönderildi" bildirimlerinden olası veri sızdırma (DLP) sinyali çıkarır.
/// Oltalama göstergesi değildir; şirket kullanıcısının dış bir adrese dosya gönderdiğini işaret eder.
/// </summary>
public static partial class DlpAnalyzer
{
    public sealed record TransferService(string Name, string[] Domains, string? LocalPartPrefix = null);

    /// <summary>Bildirim gönderen dosya aktarım/paylaşım servisleri (From alan adına göre eşleşir).</summary>
    public static readonly List<TransferService> Services = new()
    {
        new("WeTransfer", new[] { "wetransfer.com" }),
        new("Dropbox", new[] { "dropbox.com", "dropboxmail.com" }),
        new("Google Drive", new[] { "google.com" }, "drive-shares"),
        new("OneDrive/SharePoint", new[] { "sharepointonline.com", "sharepoint.com", "onedrive.com" }),
        new("Smash", new[] { "fromsmash.com", "fromsmash.co" }),
        new("Send Anywhere", new[] { "send-anywhere.com", "sendanywhere.com" }),
        new("MEGA", new[] { "mega.nz", "mega.io" }),
        new("Filemail", new[] { "filemail.com" }),
        new("Box", new[] { "box.com" }),
        new("Jumbo", new[] { "jumbomail.me" }),
        new("SwissTransfer", new[] { "swisstransfer.com" }),
    };

    private const string Addr = @"([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)";

    /// <summary>Dışarı gönderim kalıpları; 1. grup alıcı adresidir. "shared with you" gibi gelen paylaşımlar adres içermediği için eşleşmez.</summary>
    private static readonly Regex[] Outbound =
    {
        new(Addr + @"\s+(?:e-?posta\s+)?adres(?:ine|lerine)\s+(?:\p{L}+\s+){0,3}?(?:gönderil|iletil|paylaşıl|aktarıl)", RegexOptions.IgnoreCase),
        new(Addr + @"\s+(?:ile|kişisiyle)\s+(?:\p{L}+\s+){0,2}?paylaşıl", RegexOptions.IgnoreCase),
        new(@"\b(?:sent|shared|delivered|transferred|forwarded)\s+(?:[\p{L}']+\s+){0,4}?(?:to|with)\s+" + Addr, RegexOptions.IgnoreCase),
    };

    public static IEnumerable<Finding> Check(ParsedMail mail, IReadOnlyList<string> companyDomains)
    {
        var service = ServiceOf(mail.FromAddress);
        if (service == null) yield break;
        var body = mail.TextBody;
        if (string.IsNullOrWhiteSpace(body) && !string.IsNullOrWhiteSpace(mail.HtmlBody)) body = LinkAnalyzer.HtmlToText(mail.HtmlBody!);
        var text = Regex.Replace((mail.Subject ?? "") + "\n" + body, @"\s+", " ");

        var notified = mail.To.Select(DomainTools.DomainOf).ToList();
        var recipients = Outbound.SelectMany(re => re.Matches(text).Select(m => m.Groups[1].Value.TrimEnd('.').ToLowerInvariant()))
            .Distinct()
            .Where(a => !mail.To.Any(t => t.Equals(a, StringComparison.OrdinalIgnoreCase)))
            .Where(a => !IsCompany(DomainTools.DomainOf(a), companyDomains) && !service.Domains.Any(d => DomainTools.SameOrganization(DomainTools.DomainOf(a), d)))
            .ToList();
        if (recipients.Count == 0) yield break;

        var freemail = recipients.Where(a => DomainTools.Freemail.Contains(DomainTools.DomainOf(a)!)).ToList();
        var toCompanyUser = notified.Any(d => IsCompany(d, companyDomains));
        var score = freemail.Count > 0 && toCompanyUser ? 30 : 20;
        var who = string.Join(", ", recipients) + (freemail.Count > 0 ? " (ücretsiz e-posta)" : "");
        yield return new Finding(Area.VeriSizdirma, score,
            $"Olası veri sızdırma: şirket hesabından dış adrese dosya gönderimi. {service.Name} bildirimi, dosyaların {who} adresine gönderildiğini/paylaşıldığını belirtiyor. " +
            $"Bu bir oltalama göstergesi değil, DLP sinyalidir; gönderimi kullanıcıyla doğrulayın ve {service.Name} hesap geçmişini kontrol edin.");
    }

    public static TransferService? ServiceOf(string? fromAddress)
    {
        var domain = DomainTools.DomainOf(fromAddress);
        if (domain == null) return null;
        var local = fromAddress!.Contains('@') ? fromAddress[..fromAddress.LastIndexOf('@')].ToLowerInvariant() : "";
        return Services.FirstOrDefault(s => s.Domains.Any(d => DomainTools.SameOrganization(domain, d))
                                            && (s.LocalPartPrefix == null || local.StartsWith(s.LocalPartPrefix, StringComparison.OrdinalIgnoreCase)));
    }

    private static bool IsCompany(string? domain, IReadOnlyList<string> companyDomains) =>
        domain != null && companyDomains.Any(c => DomainTools.SameOrganization(domain, c));
}
