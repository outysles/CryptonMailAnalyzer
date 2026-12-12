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

    private static readonly string[] CredentialWords =
        { "login", "signin", "sign-in", "logon", "verify", "verification", "account", "password", "passwd", "secure", "update", "webscr", "auth", "sso", "wallet", "giris", "dogrula", "sifre", "hesap", "oturum" };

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

    public static IEnumerable<Finding> Check(List<LinkInfo> links, IReadOnlyList<string> companyDomains)
    {
        foreach (var link in links)
        {
            var url = link.Url;
            var lower = url.ToLowerInvariant();
            if (lower.StartsWith("javascript:") || lower.StartsWith("vbscript:"))
            {
                link.Flags.Add("script URI");
                yield return new Finding(Area.Link, 30, $"Link script çalıştırıyor: {Trunc(url)}");
                continue;
            }
            if (lower.StartsWith("data:"))
            {
                link.Flags.Add("data: URI");
                yield return new Finding(Area.Link, lower.StartsWith("data:text/html") ? 30 : 12, $"data: URI içeren link: {Trunc(url)}");
                continue;
            }
            if (lower.StartsWith("file:") || lower.StartsWith("\\\\"))
            {
                link.Flags.Add("yerel/ağ dosyası");
                yield return new Finding(Area.Link, 25, $"Yerel veya ağ dosyasına link (file:/UNC): {Trunc(url)}");
                continue;
            }
            var host = HostOf(url);
            link.Host = host;
            if (host == null) continue;

            if (link.DisplayText is { } shown)
            {
                var shownHost = ShownHost(shown);
                if (shownHost != null && !DomainTools.SameOrganization(shownHost, host))
                {
                    link.Flags.Add("görünen ≠ gerçek alan");
                    yield return new Finding(Area.Link, 28, $"Link metni \"{Trunc(shown, 60)}\" gösteriyor ama {host} adresine gidiyor.");
                }
            }
            if (DomainTools.IsIp(host))
            {
                link.Flags.Add("IP adresi");
                yield return new Finding(Area.Link, 18, $"Link alan adı yerine IP adresi kullanıyor: {host}");
            }
            if (DomainTools.IsPunycode(host))
            {
                link.Flags.Add("punycode");
                yield return new Finding(Area.Link, 14, $"Punycode (IDN) alan adı: {host} → {DomainTools.ToUnicode(host)}");
            }
            if (DomainTools.HasMixedScript(host))
            {
                link.Flags.Add("karışık alfabe");
                yield return new Finding(Area.Link, 28, $"Alan adında Latin ve Kiril/Yunan harfleri karışık: {DomainTools.ToUnicode(host)}");
            }
            if (DomainTools.Shorteners.Contains(DomainTools.Registrable(host)) || DomainTools.Shorteners.Contains(host))
            {
                link.Flags.Add("kısaltıcı");
                yield return new Finding(Area.Link, 8, $"URL kısaltıcı gerçek hedefi gizliyor: {host}");
            }
            if (DomainTools.SuspiciousTlds.Contains(DomainTools.Tld(host)))
            {
                link.Flags.Add("şüpheli TLD");
                yield return new Finding(Area.Link, 6, $"Kötüye kullanımı sık görülen uzantı: .{DomainTools.Tld(host)} ({host})");
            }
            var look = DomainTools.LookalikeOf(host, companyDomains);
            if (look != null)
            {
                link.Flags.Add("şirket alanına benzer: " + look);
                yield return new Finding(Area.Link, 32, $"Link alan adı {host}, şirket alan adı {look} ile benzer.");
            }
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                var path = Uri.UnescapeDataString(uri.AbsolutePath + uri.Query).ToLowerInvariant();
                var cred = CredentialWords.FirstOrDefault(w => path.Contains(w));
                if (cred != null)
                {
                    link.Flags.Add("kimlik bilgisi yolu");
                    yield return new Finding(Area.Link, 5, $"Yol, giriş/doğrulama sayfasını çağrıştırıyor (\"{cred}\"): {Trunc(url)}");
                }
                if (!string.IsNullOrEmpty(uri.UserInfo))
                {
                    link.Flags.Add("@ ile gizlenmiş host");
                    yield return new Finding(Area.Link, 25, $"URL'de kullanıcı bilgisi var; gerçek host @ işaretinden sonradır: {Trunc(url)}");
                }
                var q = HttpUtility.ParseQueryString(uri.Query);
                var redirects = q.AllKeys.Count(k => k != null && RedirectParams.Contains(k.ToLowerInvariant())
                                                     && (q[k]?.Contains("http", StringComparison.OrdinalIgnoreCase) ?? false));
                var embedded = Regex.Matches(Uri.UnescapeDataString(uri.Query), "https?://", RegexOptions.IgnoreCase).Count;
                if (redirects > 0 || embedded >= 2)
                {
                    link.Flags.Add("yönlendirme parametresi");
                    yield return new Finding(Area.Link, embedded >= 2 ? 10 : 5, $"Link başka bir adrese yönlendirme parametresi taşıyor: {Trunc(url)}");
                }
                if (uri.Scheme == "http" && cred != null)
                    link.Flags.Add("şifresiz http");
            }
        }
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
