using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using Crypton.Mail.Model;
using MimeKit.Text;

namespace Crypton.Mail.Analysis;

/// <summary>Linkleri HTML ve düz metinden çıkarır ve sezgisel olarak işaretler. Hiçbir link açılmaz veya ziyaret edilmez.</summary>
public static partial class LinkAnalyzer
{
    [GeneratedRegex(@"\b(?:https?|ftp)://[^\s<>""'\)\]]+|\bwww\.[^\s<>""'\)\]]+", RegexOptions.IgnoreCase)] private static partial Regex UrlRe();
    [GeneratedRegex(@"(?:^|\s)((?:[a-z0-9-]+\.)+[a-z]{2,24})(?:/|\s|$)", RegexOptions.IgnoreCase)] private static partial Regex DomainLikeRe();

    /// <summary>Tek başına giriş/doğrulama sayfasını çağrıştıran yol sözcükleri (sözcük sınırıyla aranır).</summary>
    private static readonly string[] StrongCredentialWords =
        { "login", "log-in", "signin", "sign-in", "logon", "verify", "verification", "password", "passwd", "reset", "wp-login", "owa", "sso", "auth", "oauth", "webscr", "giris", "dogrula", "sifre", "oturum" };

    /// <summary>Genel sözcükler: yalnızca gönderici dışı alanda ve kimlik bilgisi benzeri sorgu parametresiyle birlikte sayılır.</summary>
    private static readonly string[] WeakCredentialWords = { "account", "secure", "update", "wallet", "hesap" };

    /// <summary>Ayar / abonelik / bildirim yolları: genel sözcükler burada iz bırakmaz.</summary>
    private static readonly string[] BenignPathWords =
        { "unsubscribe", "opt-out", "optout", "opt_out", "preferences", "preference", "settings", "notification", "notifications", "email-settings", "manage", "privacy", "abonelik", "bildirim", "ayarlar" };

    [GeneratedRegex(@"(?:^|[?&])(?:e-?mail|user(?:name)?|login|pass(?:word)?|pwd|uid|account)=|[\w.+-]+@[\w-]+\.[\w.-]+", RegexOptions.IgnoreCase)] private static partial Regex CredentialQueryRe();

    private static readonly string[] RedirectParams = { "url", "u", "redirect", "redirect_uri", "redir", "next", "target", "dest", "destination", "goto", "continue", "return", "returnurl", "r" };

    public const int MaxLinks = 2000;

    public static List<LinkInfo> Extract(ParsedMail mail)
    {
        var links = new List<LinkInfo>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(mail.HtmlBody)) ExtractHtml(mail.HtmlBody, links, seen);
        if (!string.IsNullOrEmpty(mail.TextBody)) ExtractText(mail.TextBody, "metin", links, seen);
        foreach (var a in mail.Attachments)
        {
            var lower = a.FileName.ToLowerInvariant();
            if (a.Data.Length > 2 * 1024 * 1024) continue;
            if (lower.EndsWith(".txt") || lower.EndsWith(".csv") || lower.EndsWith(".url") || lower.EndsWith(".ics"))
                ExtractText(Encoding.UTF8.GetString(a.Data), "ek: " + a.FileName, links, seen);
            else if (lower.EndsWith(".html") || lower.EndsWith(".htm") || lower.EndsWith(".svg"))
                ExtractHtml(Encoding.UTF8.GetString(a.Data), links, seen, "ek: " + a.FileName);
        }
        return links;
    }

    public static void ExtractHtml(string html, List<LinkInfo> links, HashSet<string> seen, string source = "HTML")
    {
        using var reader = new StringReader(html);
        var tokenizer = new HtmlTokenizer(reader);
        string? href = null;
        var text = new StringBuilder();
        while (tokenizer.ReadNextToken(out var token) && links.Count < MaxLinks)
        {
            if (token is HtmlTagToken tag)
            {
                if (tag.Id == HtmlTagId.A && !tag.IsEndTag)
                {
                    href = tag.Attributes.FirstOrDefault(a => a.Id == HtmlAttributeId.Href)?.Value?.Trim();
                    text.Clear();
                    if (tag.IsEmptyElement && href != null) { Add(links, seen, href, null, source); href = null; }
                }
                else if (tag.Id == HtmlTagId.A && tag.IsEndTag && href != null)
                {
                    Add(links, seen, href, Normalize(text.ToString()), source);
                    href = null;
                }
                else if (tag.Id is HtmlTagId.Form or HtmlTagId.IFrame or HtmlTagId.Image or HtmlTagId.Area or HtmlTagId.Base && !tag.IsEndTag)
                {
                    var attr = tag.Attributes.FirstOrDefault(a => a.Id is HtmlAttributeId.Action or HtmlAttributeId.Src or HtmlAttributeId.Href)?.Value?.Trim();
                    if (!string.IsNullOrEmpty(attr) && !attr.StartsWith("cid:", StringComparison.OrdinalIgnoreCase))
                        Add(links, seen, attr, null, source + " <" + tag.Name.ToLowerInvariant() + ">");
                }
            }
            else if (token is HtmlDataToken data && href != null)
            {
                text.Append(data.Data);
            }
        }
    }

    private static string Normalize(string s) => Regex.Replace(HttpUtility.HtmlDecode(s), @"\s+", " ").Trim();

    public static void ExtractText(string text, string source, List<LinkInfo> links, HashSet<string> seen)
    {
        foreach (Match m in UrlRe().Matches(text))
        {
            if (links.Count >= MaxLinks) break;
            var url = m.Value.TrimEnd('.', ',', ';', ':', '!', '?');
            Add(links, seen, url.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? "http://" + url : url, null, source);
        }
    }

    private static void Add(List<LinkInfo> links, HashSet<string> seen, string url, string? display, string source)
    {
        if (url.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) || url.StartsWith('#') || url.StartsWith("tel:", StringComparison.OrdinalIgnoreCase)) return;
        if (!seen.Add(url + "\u0001" + display)) return;
        links.Add(new LinkInfo { Url = url, DisplayText = string.IsNullOrEmpty(display) ? null : display, Source = source });
    }

    public static string? HostOf(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var u) && !string.IsNullOrEmpty(u.Host)) return u.Host.ToLowerInvariant();
        return null;
    }

    /// <summary>
    /// Linkleri denetler. Aynı kural + aynı kayıtlı alan adı için tek bulgu üretilir ("N link" sayısıyla), böylece
    /// benzer linkler puanı katlamaz. <paramref name="senderDomain"/> (From alan adı) ile aynı kuruluşa giden linklerde
    /// kimlik bilgisi yolu puan almaz.
    /// </summary>
    public static IEnumerable<Finding> Check(List<LinkInfo> links, IReadOnlyList<string> companyDomains, string? senderDomain = null)
    {
        var groups = new List<(string Key, Finding First, int Count)>();
        foreach (var (key, f) in CheckEach(links, companyDomains, senderDomain))
        {
            var i = groups.FindIndex(g => g.Key == key);
            if (i < 0) groups.Add((key, f, 1));
            else groups[i] = (groups[i].Key, groups[i].First, groups[i].Count + 1);
        }
        foreach (var (_, f, n) in groups)
            yield return n > 1 ? f with { Text = f.Text + $" ({n} link)" } : f;
    }

    private static IEnumerable<(string Key, Finding Finding)> CheckEach(List<LinkInfo> links, IReadOnlyList<string> companyDomains, string? senderDomain)
    {
        foreach (var link in links)
        {
            var url = link.Url;
            var lower = url.ToLowerInvariant();
            if (lower.StartsWith("javascript:") || lower.StartsWith("vbscript:"))
            {
                link.Flags.Add("script URI");
                yield return ("script|" + url, new Finding(Area.Link, 30, $"Link script çalıştırıyor: {Trunc(url)}"));
                continue;
            }
            if (lower.StartsWith("data:"))
            {
                link.Flags.Add("data: URI");
                yield return ("data|" + url, new Finding(Area.Link, lower.StartsWith("data:text/html") ? 30 : 12, $"data: URI içeren link: {Trunc(url)}"));
                continue;
            }
            if (lower.StartsWith("file:") || lower.StartsWith("\\\\"))
            {
                link.Flags.Add("yerel/ağ dosyası");
                yield return ("file|" + url, new Finding(Area.Link, 25, $"Yerel veya ağ dosyasına link (file:/UNC): {Trunc(url)}"));
                continue;
            }
            var host = HostOf(url);
            link.Host = host;
            if (host == null) continue;
            var reg = DomainTools.Registrable(host);
            var mismatch = false;

            if (link.DisplayText is { } shown)
            {
                var shownHost = ShownHost(shown);
                if (shownHost != null && !DomainTools.SameOrganization(shownHost, host))
                {
                    mismatch = true;
                    link.Flags.Add("görünen ≠ gerçek alan");
                    yield return ("shown|" + reg + "|" + DomainTools.Registrable(shownHost),
                        new Finding(Area.Link, 28, $"Link metni \"{Trunc(shown, 60)}\" gösteriyor ama {host} adresine gidiyor."));
                }
            }
            if (DomainTools.IsIp(host))
            {
                link.Flags.Add("IP adresi");
                yield return ("ip|" + reg, new Finding(Area.Link, 18, $"Link alan adı yerine IP adresi kullanıyor: {host}"));
            }
            if (DomainTools.IsPunycode(host))
            {
                link.Flags.Add("punycode");
                yield return ("puny|" + reg, new Finding(Area.Link, 14, $"Punycode (IDN) alan adı: {host} → {DomainTools.ToUnicode(host)}"));
            }
            if (DomainTools.HasMixedScript(host))
            {
                link.Flags.Add("karışık alfabe");
                yield return ("mixed|" + reg, new Finding(Area.Link, 28, $"Alan adında Latin ve Kiril/Yunan harfleri karışık: {DomainTools.ToUnicode(host)}"));
            }
            if (DomainTools.Shorteners.Contains(reg) || DomainTools.Shorteners.Contains(host))
            {
                link.Flags.Add("kısaltıcı");
                yield return ("short|" + reg, new Finding(Area.Link, 8, $"URL kısaltıcı gerçek hedefi gizliyor: {host}"));
            }
            if (DomainTools.SuspiciousTlds.Contains(DomainTools.Tld(host)))
            {
                link.Flags.Add("şüpheli TLD");
                yield return ("tld|" + reg, new Finding(Area.Link, 6, $"Kötüye kullanımı sık görülen uzantı: .{DomainTools.Tld(host)} ({host})"));
            }
            var look = DomainTools.LookalikeOf(host, companyDomains);
            if (look != null)
            {
                link.Flags.Add("şirket alanına benzer: " + look);
                yield return ("look|" + reg, new Finding(Area.Link, 32, $"Link alan adı {host}, şirket alan adı {look} ile benzer."));
            }
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                var senderSite = senderDomain != null && DomainTools.SameOrganization(host, senderDomain) && !mismatch;
                var cred = CredentialWord(uri, senderSite);
                if (cred != null)
                {
                    link.Flags.Add(senderSite ? "kimlik bilgisi yolu (gönderici alanı)" : "kimlik bilgisi yolu");
                    yield return senderSite
                        ? ("cred|" + reg, new Finding(Area.Link, 0, $"Gönderici alan adındaki ({reg}) link yolu giriş/hesap sayfasını çağrıştırıyor (\"{cred}\"); gönderici kendi sitesine yönlendirdiği için puanlanmadı: {Trunc(url)}"))
                        : ("cred|" + reg, new Finding(Area.Link, 5, $"Yol, giriş/doğrulama sayfasını çağrıştırıyor (\"{cred}\"): {Trunc(url)}"));
                }
                if (!string.IsNullOrEmpty(uri.UserInfo))
                {
                    link.Flags.Add("@ ile gizlenmiş host");
                    yield return ("userinfo|" + reg, new Finding(Area.Link, 25, $"URL'de kullanıcı bilgisi var; gerçek host @ işaretinden sonradır: {Trunc(url)}"));
                }
                var q = HttpUtility.ParseQueryString(uri.Query);
                var redirects = q.AllKeys.Count(k => k != null && RedirectParams.Contains(k.ToLowerInvariant())
                                                     && (q[k]?.Contains("http", StringComparison.OrdinalIgnoreCase) ?? false));
                var embedded = Regex.Matches(Uri.UnescapeDataString(uri.Query), "https?://", RegexOptions.IgnoreCase).Count;
                if (redirects > 0 || embedded >= 2)
                {
                    link.Flags.Add("yönlendirme parametresi");
                    yield return ("redir|" + reg, new Finding(Area.Link, embedded >= 2 ? 10 : 5, $"Link başka bir adrese yönlendirme parametresi taşıyor: {Trunc(url)}"));
                }
                if (uri.Scheme == "http" && cred != null)
                    link.Flags.Add("şifresiz http");
            }
        }
    }

    private static bool HasWord(string text, string word) =>
        Regex.IsMatch(text, @"(?<![a-z0-9])" + Regex.Escape(word) + @"(?![a-z0-9])");

    /// <summary>Yolda kimlik bilgisi sayfası işareti. Genel sözcükler (account vb.) yalnızca gönderici dışı alanda,
    /// ayar/abonelik yolu olmayan ve kimlik bilgisi benzeri sorgu taşıyan linklerde sayılır.</summary>
    private static string? CredentialWord(Uri uri, bool senderSite)
    {
        var path = Uri.UnescapeDataString(uri.AbsolutePath).ToLowerInvariant();
        var query = Uri.UnescapeDataString(uri.Query).ToLowerInvariant();
        var all = path + " " + query;
        var strong = StrongCredentialWords.FirstOrDefault(w => HasWord(all, w));
        if (strong != null) return strong;
        if (senderSite || BenignPathWords.Any(w => all.Contains(w))) return null;
        var weak = WeakCredentialWords.FirstOrDefault(w => HasWord(path, w));
        return weak != null && CredentialQueryRe().IsMatch("?" + uri.Query.TrimStart('?')) ? weak : null;
    }

    /// <summary>Link metni bir adres/alan adı gibi görünüyorsa o hostu döndürür.</summary>
    public static string? ShownHost(string shown)
    {
        var s = shown.Trim();
        var m = UrlRe().Match(s);
        if (m.Success)
        {
            var u = m.Value.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? "http://" + m.Value : m.Value;
            return HostOf(u);
        }
        var d = DomainLikeRe().Match(" " + s + " ");
        if (d.Success && d.Groups[1].Value.Contains('.') && !s.Contains(' ')) return d.Groups[1].Value.ToLowerInvariant();
        return null;
    }

    private static string Trunc(string s, int n = 100) => s.Length <= n ? s : s[..n] + "…";

    /// <summary>HTML'yi script/stil çalıştırmadan, uzak içerik yüklemeden düz metne çevirir.</summary>
    public static string HtmlToText(string html)
    {
        try { return new HtmlToText().Convert(html); }
        catch (Exception) { return Regex.Replace(html, "<[^>]+>", " "); }
    }
}
