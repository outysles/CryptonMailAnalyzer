using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Crypton.Mail.Analysis;

/// <summary>Alan adı karşılaştırma yardımcıları: kayıtlı alan adı tahmini, benzer alan adı, punycode ve karışık alfabe tespiti.</summary>
public static class DomainTools
{
    private static readonly HashSet<string> SecondLevel = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr", "bel.tr", "gen.tr", "biz.tr", "info.tr", "av.tr", "web.tr",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.nz", "com.br", "com.cn", "co.za", "co.in", "com.mx",
    };

    public static readonly HashSet<string> Freemail = new(StringComparer.OrdinalIgnoreCase)
    {
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com", "aol.com",
        "icloud.com", "me.com", "mail.com", "gmx.com", "gmx.de", "gmx.net", "web.de", "yandex.com", "yandex.ru", "mail.ru",
        "protonmail.com", "proton.me", "zoho.com", "tutanota.com", "hotmail.com.tr", "yahoo.com.tr", "windowslive.com", "qq.com", "163.com",
    };

    public static readonly HashSet<string> Shorteners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy",
        "tiny.cc", "s.id", "t.ly", "v.gd", "lnkd.in", "bl.ink", "short.io", "qrco.de", "urlz.fr", "shorte.st", "adf.ly", "x.co",
    };

    public static readonly HashSet<string> SuspiciousTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "zip", "mov", "top", "xyz", "click", "link", "work", "gq", "ml", "cf", "tk", "ga", "buzz", "rest", "country", "kim", "cam",
        "loan", "men", "date", "racing", "review", "stream", "download", "monster", "quest", "sbs", "cfd", "lol", "icu", "su",
    };

    public static string? DomainOf(string? address)
    {
        if (string.IsNullOrWhiteSpace(address)) return null;
        var at = address.LastIndexOf('@');
        var d = (at >= 0 ? address[(at + 1)..] : address).Trim().Trim('>', '<', '.', ' ').ToLowerInvariant();
        return d.Length == 0 ? null : d;
    }

    /// <summary>Kayıtlı alan adı tahmini (Public Suffix List kullanılmaz; yaygın ikinci düzey uzantılar dikkate alınır).</summary>
    public static string Registrable(string host)
    {
        host = host.Trim('.').ToLowerInvariant();
        if (IsIp(host)) return host;
        var parts = host.Split('.');
        if (parts.Length <= 2) return host;
        var lastTwo = parts[^2] + "." + parts[^1];
        return SecondLevel.Contains(lastTwo) ? parts[^3] + "." + lastTwo : lastTwo;
    }

    public static bool SameOrganization(string? a, string? b) =>
        a != null && b != null && Registrable(a).Equals(Registrable(b), StringComparison.OrdinalIgnoreCase);

    public static bool IsIp(string host) => IPAddress.TryParse(host.Trim('[', ']'), out _);

    public static bool IsPrivateIp(string ip)
    {
        if (!IPAddress.TryParse(ip.Trim('[', ']'), out var a)) return false;
        if (IPAddress.IsLoopback(a)) return true;
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
            return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6UniqueLocal || (a.IsIPv4MappedToIPv6 && IsPrivateIp(a.MapToIPv4().ToString()));
        var b = a.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
               || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] == 0;
    }

    public static bool IsPunycode(string host) => host.Split('.').Any(l => l.StartsWith("xn--", StringComparison.OrdinalIgnoreCase));

    public static string ToUnicode(string host)
    {
        try { return new IdnMapping().GetUnicode(host); } catch (ArgumentException) { return host; }
    }

    public static string Tld(string host)
    {
        var i = host.LastIndexOf('.');
        return i < 0 ? "" : host[(i + 1)..].ToLowerInvariant();
    }

    /// <summary>Latin ve Kiril/Yunan harflerinin aynı etikette karışması (ör. "pаypal" içinde Kiril 'а').</summary>
    public static bool HasMixedScript(string host)
    {
        foreach (var label in ToUnicode(host).Split('.'))
        {
            bool latin = false, other = false;
            foreach (var c in label)
            {
                if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z') latin = true;
                else if (c is >= '\u0370' and <= '\u03FF' or >= '\u0400' and <= '\u04FF') other = true;
            }
            if (latin && other) return true;
        }
        return false;
    }

    private static readonly Dictionary<char, string> Confusables = new()
    {
        ['а'] = "a", ['е'] = "e", ['о'] = "o", ['р'] = "p", ['с'] = "c", ['у'] = "y", ['х'] = "x", ['і'] = "i", ['ј'] = "j", ['ѕ'] = "s",
        ['һ'] = "h", ['ԁ'] = "d", ['ԛ'] = "q", ['ԝ'] = "w", ['ο'] = "o", ['α'] = "a", ['ν'] = "v", ['τ'] = "t", ['κ'] = "k", ['ι'] = "i",
        ['0'] = "o", ['1'] = "l", ['3'] = "e", ['5'] = "s", ['ı'] = "i", ['ş'] = "s", ['ğ'] = "g", ['ü'] = "u", ['ö'] = "o", ['ç'] = "c",
        ['|'] = "l", ['!'] = "i",
    };

    /// <summary>Görsel iskelet: benzer görünen karakterleri tek forma indirger (rn→m, vv→w, 0→o, Kiril а→a, I→l ...).</summary>
    public static string Skeleton(string host)
    {
        var u = ToUnicode(host).ToLowerInvariant();
        var sb = new StringBuilder(u.Length);
        foreach (var c in u.Normalize(NormalizationForm.FormC))
            sb.Append(Confusables.TryGetValue(c, out var r) ? r : c.ToString());
        return sb.ToString().Replace("rn", "m").Replace("vv", "w").Replace("cl", "d").Replace("i", "l");
    }

    public static int Levenshtein(string a, string b)
    {
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++) prev[j] = j;
        for (var i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            (prev, cur) = (cur, prev);
        }
        return prev[b.Length];
    }

    /// <summary>Alan adı, şirket alan adlarından birine benziyor ama aynısı değilse o alan adını döndürür.</summary>
    public static string? LookalikeOf(string host, IEnumerable<string> companyDomains)
    {
        var reg = Registrable(host);
        var regLabel = reg.Split('.')[0];
        foreach (var raw in companyDomains)
        {
            var company = raw.Trim().ToLowerInvariant();
            if (company.Length == 0) continue;
            if (SameOrganization(host, company)) return null;
            var compLabel = Registrable(company).Split('.')[0];
            if (Skeleton(reg) == Skeleton(Registrable(company))) return company;
            if (compLabel.Length >= 4 && Skeleton(regLabel) == Skeleton(compLabel)) return company; // farklı uzantı: firma.co ↔ firma.com
            var dist = Levenshtein(regLabel, compLabel);
            if (compLabel.Length >= 5 && dist > 0 && dist <= (compLabel.Length >= 9 ? 2 : 1)) return company;
            // Alt alan adında şirket adı: firma.com.guvenli-giris.xyz
            if (compLabel.Length >= 4 && host.Contains(compLabel, StringComparison.OrdinalIgnoreCase) && !host.EndsWith(company, StringComparison.OrdinalIgnoreCase)) return company;
        }
        return null;
    }
}
