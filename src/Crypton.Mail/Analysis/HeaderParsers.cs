using System.Globalization;
using System.Text.RegularExpressions;
using Crypton.Mail.Model;
using MimeKit.Utils;

namespace Crypton.Mail.Analysis;

/// <summary>Authentication-Results / ARC-Authentication-Results / Received-SPF ayrıştırıcı. Sonuçlar alıcı sunucunun raporudur, yerelde doğrulanmaz.</summary>
public static partial class AuthResultsParser
{
    [GeneratedRegex(@"\((?>[^()]+|\((?<d>)|\)(?<-d>))*(?(d)(?!))\)")]
    private static partial Regex Comment();

    [GeneratedRegex(@"^\s*(?<m>[A-Za-z0-9-]+)\s*=\s*(?<r>[A-Za-z]+)(?<rest>.*)$", RegexOptions.Singleline)]
    private static partial Regex MethodRe();

    [GeneratedRegex(@"(?<k>header\.from|header\.d|header\.i|smtp\.mailfrom|smtp\.helo|policy\.d)\s*=\s*(?<v>[^\s;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex PropRe();

    public static AuthStatus ToStatus(string s) => s.ToLowerInvariant() switch
    {
        "pass" => AuthStatus.Pass,
        "fail" or "hardfail" => AuthStatus.Fail,
        "softfail" => AuthStatus.SoftFail,
        "neutral" => AuthStatus.Neutral,
        "none" => AuthStatus.None,
        "temperror" => AuthStatus.TempError,
        "permerror" => AuthStatus.PermError,
        _ => AuthStatus.Diger,
    };

    public static List<AuthResult> Parse(ParsedMail mail)
    {
        var list = new List<AuthResult>();
        foreach (var v in mail.HeaderValues("Authentication-Results")) list.AddRange(ParseHeader(v, "Authentication-Results"));
        foreach (var v in mail.HeaderValues("ARC-Authentication-Results")) list.AddRange(ParseHeader(v, "ARC-Authentication-Results"));
        foreach (var v in mail.HeaderValues("Received-SPF"))
        {
            var r = ParseReceivedSpf(v);
            if (r != null) list.Add(r);
        }
        return list;
    }

    public static IEnumerable<AuthResult> ParseHeader(string value, string source)
    {
        var clean = Comment().Replace(value.Replace("\r", " ").Replace("\n", " "), " ");
        var parts = clean.Split(';');
        // İlk parça authserv-id'dir (ARC'de önce "i=1" gelir).
        foreach (var p in parts.Skip(1).Concat(parts.Take(1).Where(x => x.Contains('=') && !x.TrimStart().StartsWith("i=", StringComparison.OrdinalIgnoreCase))))
        {
            var m = MethodRe().Match(p);
            if (!m.Success) continue;
            var method = m.Groups["m"].Value.ToLowerInvariant();
            if (method is not ("spf" or "dkim" or "dmarc" or "arc" or "compauth" or "bimi")) continue;
            string? domain = null;
            foreach (Match pm in PropRe().Matches(m.Groups["rest"].Value))
            {
                var k = pm.Groups["k"].Value.ToLowerInvariant();
                var val = pm.Groups["v"].Value.Trim('"');
                if (k is "header.from" or "header.d" or "policy.d") domain = val;
                else if (k is "smtp.mailfrom" or "header.i") domain ??= DomainTools.DomainOf(val);
                else domain ??= val;
            }
            var raw = m.Groups["r"].Value.ToLowerInvariant();
            yield return new AuthResult(method.ToUpperInvariant(), ToStatus(raw), raw, domain, source);
        }
    }

    public static AuthResult? ParseReceivedSpf(string value)
    {
        var m = Regex.Match(value, @"^\s*([A-Za-z]+)");
        if (!m.Success) return null;
        var env = Regex.Match(value, @"envelope-from=""?<?([^\s;"">]+)", RegexOptions.IgnoreCase);
        var raw = m.Groups[1].Value.ToLowerInvariant();
        return new AuthResult("SPF", ToStatus(raw), raw, env.Success ? DomainTools.DomainOf(env.Groups[1].Value) : null, "Received-SPF");
    }
}

/// <summary>Received başlıklarını gönderen → alıcı sırasına çevirir (başlıklar en yeni en üstte yazılır).</summary>
public static partial class ReceivedParser
{
    [GeneratedRegex(@"\bfrom\s+(?<v>\S+)", RegexOptions.IgnoreCase)] private static partial Regex FromRe();
    [GeneratedRegex(@"\bby\s+(?<v>\S+)", RegexOptions.IgnoreCase)] private static partial Regex ByRe();
    [GeneratedRegex(@"\bwith\s+(?<v>[A-Za-z0-9]+)", RegexOptions.IgnoreCase)] private static partial Regex WithRe();
    [GeneratedRegex(@"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")] private static partial Regex Ipv4Re();
    [GeneratedRegex(@"\[(?:IPv6:)?(?<v>[0-9a-fA-F:]{6,})\]")] private static partial Regex Ipv6Re();

    public static List<Hop> Parse(ParsedMail mail)
    {
        var raw = mail.HeaderValues("Received").Reverse().ToList();
        var hops = new List<Hop>();
        DateTimeOffset? prev = null;
        for (var i = 0; i < raw.Count; i++)
        {
            var r = raw[i].Replace("\r", " ").Replace("\n", " ");
            var semi = r.LastIndexOf(';');
            DateTimeOffset? time = null;
            if (semi >= 0 && DateUtils.TryParse(r[(semi + 1)..].Trim(), out var dt)) time = dt;
            var body = semi >= 0 ? r[..semi] : r;
            var ips = Ipv4Re().Matches(body).Select(m => m.Value)
                .Concat(Ipv6Re().Matches(body).Select(m => m.Groups["v"].Value).Where(v => System.Net.IPAddress.TryParse(v, out _)))
                .Distinct().ToList();
            TimeSpan? delay = time != null && prev != null ? time - prev : null;
            hops.Add(new Hop(i + 1, Grab(FromRe(), body), Grab(ByRe(), body), Grab(WithRe(), body), ips, time, delay, r.Trim()));
            if (time != null) prev = time;
        }
        return hops;
    }

    private static string? Grab(Regex re, string s)
    {
        var m = re.Match(s);
        return m.Success ? m.Groups["v"].Value.Trim('(', ')', ';') : null;
    }

    public static IEnumerable<Finding> Check(IReadOnlyList<Hop> hops, DateTimeOffset? mailDate)
    {
        if (hops.Count == 0)
        {
            yield return new Finding(Area.Received, 4, "Received başlığı yok; ileti yolu doğrulanamıyor (taslak veya elle oluşturulmuş olabilir).");
            yield break;
        }
        foreach (var h in hops)
        {
            if (h.Delay is { } d && d < TimeSpan.FromMinutes(-2))
                yield return new Finding(Area.Received, 10, $"Adım {h.Index}: zaman geriye gidiyor ({(-d).TotalMinutes:0} dk). Başlıklar sahte veya saatler hatalı olabilir.");
            else if (h.Delay is { } d2 && d2 > TimeSpan.FromHours(6))
                yield return new Finding(Area.Received, 4, $"Adım {h.Index}: çok uzun gecikme ({d2.TotalHours:0.#} saat).");
        }
        // İlk adımda (gönderen tarafı) özel IP normaldir; ortadaki adımlarda özel IP'den sonra genel IP'ye dönüş tuhaftır.
        var publicSeen = false;
        foreach (var h in hops)
        {
            var pub = h.Ips.Any(ip => !DomainTools.IsPrivateIp(ip));
            var priv = h.Ips.Count > 0 && h.Ips.All(DomainTools.IsPrivateIp);
            if (publicSeen && priv && h.Index < hops.Count)
                yield return new Finding(Area.Received, 0, $"Adım {h.Index}: genel ağdan sonra yalnızca özel IP ({h.IpsText}). İç röle olabilir; bilgi amaçlı.");
            publicSeen |= pub;
        }
        if (mailDate != null && hops[^1].Time is { } last && (last - mailDate.Value).Duration() > TimeSpan.FromDays(2))
            yield return new Finding(Area.Received, 5, $"Date başlığı ile son alım zamanı arasında {(last - mailDate.Value).Duration().TotalDays:0} gün fark var.");
    }

    public static string FormatTime(DateTimeOffset t) => t.ToString("u", CultureInfo.InvariantCulture);
}
