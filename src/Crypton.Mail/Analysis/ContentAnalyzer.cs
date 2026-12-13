using System.Globalization;
using System.Text.RegularExpressions;
using Crypton.Mail.Model;

namespace Crypton.Mail.Analysis;

/// <summary>Gövde metninde sosyal mühendislik kalıplarını (hediye çeki, kimlik bilgisi isteme, aciliyet, ödeme, gizlilik) arar.</summary>
public static class ContentAnalyzer
{
    private static readonly CultureInfo Tr = new("tr-TR");

    private static readonly (string Name, int Score, string[] Words)[] Groups =
    {
        ("Kimlik bilgisi / kod isteme", 15, new[] { "şifre", "şifrenizi", "parola", "kullanıcı adı", "doğrulama kodu", "onay kodu", "sms kodu", "hesabınızı doğrula", "giriş yapın", "oturum açın", "password", "verify your", "confirm your account", "login credentials" }),
        ("Hediye / ödül vaadi", 12, new[] { "hediye çeki", "hediye kart", "alışveriş kodu", "alışveriş çeki", "alışveriş kartı", "sanal kart", "kazandınız", "ödül", "destek paketi", "destek fonu", "promosyon", "gift card", "you have won", "voucher" }),
        ("Ödeme / para talebi", 8, new[] { "iban", "havale", "eft", "ödeme yap", "fatura", "tutarında", "bakiye", "kripto", "bitcoin", "wire transfer", "invoice", "payment" }),
        ("Aciliyet / tehdit", 8, new[] { "acil", "hemen", "son gün", "24 saat", "48 saat", "askıya", "kapatılacak", "iptal edilecek", "son kullanım", "bloke", "urgent", "immediately", "suspended" }),
        ("Gizlilik / otorite baskısı", 12, new[] { "gizli tut", "kimseyle paylaşma", "toplantıdayım", "müsait misin", "kimseye söyleme", "are you available", "keep this confidential" }),
    };

    public static IEnumerable<Finding> Check(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) yield break;
        var t = text.ToLower(Tr);
        var hit = 0;
        foreach (var (name, score, words) in Groups)
        {
            var found = words.Where(w => Regex.IsMatch(t, @"(?<!\w)" + Regex.Escape(w), RegexOptions.CultureInvariant)).ToList();
            if (found.Count == 0) continue;
            hit++;
            yield return new Finding(Area.Icerik, found.Count > 1 ? score + 4 : score, $"{name}: \"{string.Join("\", \"", found.Take(5))}\".");
        }
        if (hit >= 3)
            yield return new Finding(Area.Icerik, 12, $"Gövdede {hit} farklı sosyal mühendislik kalıbı birlikte geçiyor (oltalama / dolandırıcılık metni olabilir).");
    }

    public static string? BodyText(ParsedMail mail) =>
        !string.IsNullOrWhiteSpace(mail.TextBody) ? mail.TextBody
        : !string.IsNullOrWhiteSpace(mail.HtmlBody) ? LinkAnalyzer.HtmlToText(mail.HtmlBody!) : null;
}
