using System.Globalization;
using System.Text.RegularExpressions;
using Crypton.Mail.Analysis;
using Crypton.Mail.Model;

namespace Crypton.Mail.Parsing;

/// <summary>Gövdeye "ilet" ile gömülmüş (dosya eki olmayan) asıl iletiyi bulur:
/// Outlook/Gmail'in "Kimden: / Gönderildi: / Konu:" (From / Sent / Subject) başlık bloğu.</summary>
public static partial class InlineForward
{
    [GeneratedRegex(@"^[\s>*]*(?:from|kimden|gönderen|von|de)\s*\*?:\*?\s*(.*)$", RegexOptions.IgnoreCase)] private static partial Regex FromLine();
    [GeneratedRegex(@"^[\s>*]*(?:sent|date|gönderildi|gönderilme tarihi|tarih|gesendet)\s*\*?:\*?\s*(.*)$", RegexOptions.IgnoreCase)] private static partial Regex DateLine();
    [GeneratedRegex(@"^[\s>*]*(?:subject|konu|betreff)\s*\*?:\*?\s*(.*)$", RegexOptions.IgnoreCase)] private static partial Regex SubjectLine();
    [GeneratedRegex(@"^[\s>*]*(?:to|kime|cc|bilgi|an)\s*\*?:", RegexOptions.IgnoreCase)] private static partial Regex RecipientLine();
    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")] private static partial Regex EmailRe();
    [GeneratedRegex(@"(?:from|kimden|gönderen|von)\s*(?:</?[a-z][^>]*>\s*)*:", RegexOptions.IgnoreCase)] private static partial Regex HtmlFromLabel();
    [GeneratedRegex(@"(?:subject|konu|betreff)\s*(?:</?[a-z][^>]*>\s*)*:", RegexOptions.IgnoreCase)] private static partial Regex HtmlSubjectLabel();

    public sealed record Split(string HeadText, string? HeadHtml, ParsedMail Inner);

    public static Split? Find(ParsedMail mail)
    {
        var text = mail.TextBody;
        if (string.IsNullOrWhiteSpace(text) && !string.IsNullOrWhiteSpace(mail.HtmlBody)) text = LinkAnalyzer.HtmlToText(mail.HtmlBody!);
        if (string.IsNullOrWhiteSpace(text)) return null;

        var lines = text.Replace("\r\n", "\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var fm = FromLine().Match(lines[i]);
            if (!fm.Success) continue;
            int subj = -1, date = -1;
            for (var j = i + 1; j < Math.Min(lines.Length, i + 10); j++)
            {
                if (date < 0 && DateLine().IsMatch(lines[j])) date = j;
                if (SubjectLine().IsMatch(lines[j])) { subj = j; break; }
            }
            if (subj < 0 || date < 0) continue;

            var bodyStart = subj + 1;
            while (bodyStart < lines.Length && RecipientLine().IsMatch(lines[bodyStart])) bodyStart++;
            var inner = new ParsedMail { Format = "iletilen" };
            var (name, addr) = ParseSender(fm.Groups[1].Value);
            inner.FromName = name;
            inner.FromAddress = addr;
            inner.Subject = SubjectLine().Match(lines[subj]).Groups[1].Value.Trim();
            inner.Date = ParseDate(DateLine().Match(lines[date]).Groups[1].Value);
            inner.TextBody = string.Join("\n", lines[bodyStart..]).Trim();

            string? headHtml = null;
            if (!string.IsNullOrEmpty(mail.HtmlBody))
            {
                foreach (Match hm in HtmlFromLabel().Matches(mail.HtmlBody))
                {
                    var s = HtmlSubjectLabel().Match(mail.HtmlBody, hm.Index);
                    if (!s.Success || s.Index - hm.Index > 4000) continue;
                    headHtml = mail.HtmlBody[..hm.Index];
                    inner.HtmlBody = mail.HtmlBody[hm.Index..];
                    break;
                }
            }
            return new Split(string.Join("\n", lines[..i]), headHtml, inner);
        }
        return null;
    }

    public static (string? Name, string? Address) ParseSender(string value)
    {
        var m = EmailRe().Match(value);
        var addr = m.Success ? m.Value : null;
        var name = (m.Success ? value.Remove(m.Index, m.Length) : value)
            .Replace("mailto:", "", StringComparison.OrdinalIgnoreCase)
            .Trim().Trim('<', '>', '[', ']', '(', ')', '"', '\'', ' ').Trim();
        name = Regex.Replace(name, @"\s*[<\[\(]\s*[>\]\)]\s*$", "").Trim().Trim('"');
        return (name.Length == 0 ? null : name, addr);
    }

    private static DateTimeOffset? ParseDate(string s)
    {
        s = s.Trim();
        foreach (var c in new[] { new CultureInfo("tr-TR"), CultureInfo.InvariantCulture, new CultureInfo("en-US") })
            if (DateTimeOffset.TryParse(s, c, DateTimeStyles.AssumeLocal, out var d)) return d;
        return null;
    }
}
