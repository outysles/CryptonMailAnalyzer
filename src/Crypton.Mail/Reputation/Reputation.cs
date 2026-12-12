using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Crypton.Mail.Model;

namespace Crypton.Mail.Reputation;

public enum RepStatus { Kotu, Supheli, KayitYok, Hata, Limit }

public sealed record ReputationResult(string Provider, Ioc Ioc, RepStatus Status, string Message)
{
    public string StatusText => Status switch
    {
        RepStatus.Kotu => "Kötü amaçlı",
        RepStatus.Supheli => "Şüpheli",
        RepStatus.KayitYok => "Kayıt yok",
        RepStatus.Limit => "Hız sınırı",
        _ => "Hata",
    };
    public string Value => Ioc.Value;
    public string Defanged => Ioc.Defanged;
}

/// <summary>Çevrimiçi itibar sağlayıcısı. Yalnızca IOC değeri (karma, URL, alan adı, IP) gönderilir; e-posta veya ek asla gönderilmez.</summary>
public interface IReputationProvider
{
    string Name { get; }
    bool Supports(IocType type);
    Task<ReputationResult> LookupAsync(Ioc ioc, CancellationToken ct);
}

public abstract class HttpProvider(HttpClient http, string apiKey) : IReputationProvider
{
    protected HttpClient Http { get; } = http;
    protected string ApiKey { get; } = apiKey;
    public abstract string Name { get; }
    public abstract bool Supports(IocType type);
    protected abstract Task<ReputationResult> QueryAsync(Ioc ioc, CancellationToken ct);

    public async Task<ReputationResult> LookupAsync(Ioc ioc, CancellationToken ct)
    {
        try
        {
            return await QueryAsync(ioc, ct).ConfigureAwait(false);
        }
        catch (HttpStatusException ex) when (ex.Code == HttpStatusCode.TooManyRequests)
        {
            return new(Name, ioc, RepStatus.Limit, "İstek sınırı aşıldı (HTTP 429). Bir süre sonra tekrar deneyin.");
        }
        catch (HttpStatusException ex) when (ex.Code is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return new(Name, ioc, RepStatus.Hata, $"API anahtarı geçersiz veya yetkisiz (HTTP {(int)ex.Code}).");
        }
        catch (HttpStatusException ex)
        {
            return new(Name, ioc, RepStatus.Hata, $"Sunucu hatası (HTTP {(int)ex.Code}).");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(Name, ioc, RepStatus.Hata, "Zaman aşımı.");
        }
        catch (HttpRequestException ex)
        {
            return new(Name, ioc, RepStatus.Hata, "Bağlantı hatası: " + ex.Message);
        }
        catch (JsonException)
        {
            return new(Name, ioc, RepStatus.Hata, "Beklenmeyen yanıt biçimi.");
        }
    }

    protected async Task<JsonElement?> SendAsync(HttpRequestMessage req, CancellationToken ct, bool notFoundIsNull = false)
    {
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        if (notFoundIsNull && resp.StatusCode == HttpStatusCode.NotFound) return null;
        if (!resp.IsSuccessStatusCode) throw new HttpStatusException(resp.StatusCode);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    protected static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}

public sealed class HttpStatusException(HttpStatusCode code) : Exception("HTTP " + (int)code)
{
    public HttpStatusCode Code { get; } = code;
}

/// <summary>abuse.ch URLhaus — URL ve host sorgusu.</summary>
public sealed class UrlhausProvider(HttpClient http, string apiKey) : HttpProvider(http, apiKey)
{
    public override string Name => "URLhaus";
    public override bool Supports(IocType t) => t is IocType.Url or IocType.Domain or IocType.Ip;

    protected override async Task<ReputationResult> QueryAsync(Ioc ioc, CancellationToken ct)
    {
        var isUrl = ioc.Type == IocType.Url;
        var req = new HttpRequestMessage(HttpMethod.Post, isUrl ? "https://urlhaus-api.abuse.ch/v1/url/" : "https://urlhaus-api.abuse.ch/v1/host/")
        {
            Content = new FormUrlEncodedContent(new[] { new KeyValuePair<string, string>(isUrl ? "url" : "host", ioc.Value) }),
        };
        req.Headers.Add("Auth-Key", ApiKey);
        var root = (await SendAsync(req, ct).ConfigureAwait(false))!.Value;
        var status = Str(root, "query_status");
        if (status == "no_results") return new(Name, ioc, RepStatus.KayitYok, "URLhaus'ta kayıt yok.");
        if (status != "ok") return new(Name, ioc, RepStatus.Hata, "Sorgu durumu: " + status);
        if (isUrl)
            return new(Name, ioc, RepStatus.Kotu, $"URLhaus kaydı: tehdit={Str(root, "threat")}, durum={Str(root, "url_status")}.");
        var count = root.TryGetProperty("url_count", out var c) ? c.ToString() : "?";
        return new(Name, ioc, RepStatus.Kotu, $"Bu host için URLhaus'ta {count} kötü amaçlı URL kaydı var.");
    }
}

/// <summary>abuse.ch MalwareBazaar — karma sorgusu.</summary>
public sealed class MalwareBazaarProvider(HttpClient http, string apiKey) : HttpProvider(http, apiKey)
{
    public override string Name => "MalwareBazaar";
    public override bool Supports(IocType t) => t is IocType.Sha256 or IocType.Sha1 or IocType.Md5;

    protected override async Task<ReputationResult> QueryAsync(Ioc ioc, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/")
        {
            Content = new FormUrlEncodedContent(new[] { new KeyValuePair<string, string>("query", "get_info"), new("hash", ioc.Value) }),
        };
        req.Headers.Add("Auth-Key", ApiKey);
        var root = (await SendAsync(req, ct).ConfigureAwait(false))!.Value;
        var status = Str(root, "query_status");
        if (status is "hash_not_found" or "no_results") return new(Name, ioc, RepStatus.KayitYok, "MalwareBazaar'da kayıt yok.");
        if (status != "ok") return new(Name, ioc, RepStatus.Hata, "Sorgu durumu: " + status);
        var first = root.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Array && d.GetArrayLength() > 0 ? d[0] : default;
        return new(Name, ioc, RepStatus.Kotu, $"Bilinen zararlı örnek: imza={Str(first, "signature")}, tür={Str(first, "file_type")}.");
    }
}

/// <summary>VirusTotal API v3 — dosya karması, URL, alan adı, IP.</summary>
public sealed class VirusTotalProvider(HttpClient http, string apiKey) : HttpProvider(http, apiKey)
{
    public override string Name => "VirusTotal";
    public override bool Supports(IocType t) => t is IocType.Sha256 or IocType.Url or IocType.Domain or IocType.Ip;

    public static string UrlId(string url) => Convert.ToBase64String(Encoding.UTF8.GetBytes(url)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    protected override async Task<ReputationResult> QueryAsync(Ioc ioc, CancellationToken ct)
    {
        var path = ioc.Type switch
        {
            IocType.Url => "urls/" + UrlId(ioc.Value),
            IocType.Domain => "domains/" + Uri.EscapeDataString(ioc.Value),
            IocType.Ip => "ip_addresses/" + Uri.EscapeDataString(ioc.Value),
            _ => "files/" + ioc.Value,
        };
        var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/" + path);
        req.Headers.Add("x-apikey", ApiKey);
        var root = await SendAsync(req, ct, notFoundIsNull: true).ConfigureAwait(false);
        if (root == null) return new(Name, ioc, RepStatus.KayitYok, "VirusTotal'da kayıt yok.");
        var stats = root.Value.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
        int Get(string n) => stats.TryGetProperty(n, out var v) && v.TryGetInt32(out var i) ? i : 0;
        var mal = Get("malicious");
        var sus = Get("suspicious");
        var total = mal + sus + Get("harmless") + Get("undetected");
        var status = mal >= 3 ? RepStatus.Kotu : mal + sus > 0 ? RepStatus.Supheli : RepStatus.KayitYok;
        return new(Name, ioc, status, $"{mal} motor kötü amaçlı, {sus} şüpheli (toplam {total}).");
    }
}

/// <summary>AbuseIPDB v2 — IP kontrolü.</summary>
public sealed class AbuseIpDbProvider(HttpClient http, string apiKey) : HttpProvider(http, apiKey)
{
    public override string Name => "AbuseIPDB";
    public override bool Supports(IocType t) => t == IocType.Ip;

    protected override async Task<ReputationResult> QueryAsync(Ioc ioc, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" + Uri.EscapeDataString(ioc.Value));
        req.Headers.Add("Key", ApiKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        var root = (await SendAsync(req, ct).ConfigureAwait(false))!.Value;
        var data = root.GetProperty("data");
        var score = data.GetProperty("abuseConfidenceScore").GetInt32();
        var reports = data.TryGetProperty("totalReports", out var tr) ? tr.GetInt32() : 0;
        var status = score >= 50 ? RepStatus.Kotu : score > 0 ? RepStatus.Supheli : RepStatus.KayitYok;
        return new(Name, ioc, status, $"Kötüye kullanım güveni %{score}, {reports} rapor (son 90 gün).");
    }
}

public sealed class ReputationKeys
{
    public string? AbuseCh { get; init; }
    public string? VirusTotal { get; init; }
    public string? AbuseIpDb { get; init; }
}

/// <summary>Anahtarı tanımlı sağlayıcılarla IOC'leri sırayla sorgular. Özel IP'ler ve şirket alan adları gönderilmez.</summary>
public sealed class ReputationService(IEnumerable<IReputationProvider> providers)
{
    public IReadOnlyList<IReputationProvider> Providers { get; } = providers.ToList();
    public const int MaxQueries = 60;

    public static ReputationService Create(HttpClient http, ReputationKeys keys)
    {
        var list = new List<IReputationProvider>();
        if (!string.IsNullOrWhiteSpace(keys.AbuseCh))
        {
            list.Add(new UrlhausProvider(http, keys.AbuseCh!));
            list.Add(new MalwareBazaarProvider(http, keys.AbuseCh!));
        }
        if (!string.IsNullOrWhiteSpace(keys.VirusTotal)) list.Add(new VirusTotalProvider(http, keys.VirusTotal!));
        if (!string.IsNullOrWhiteSpace(keys.AbuseIpDb)) list.Add(new AbuseIpDbProvider(http, keys.AbuseIpDb!));
        return new ReputationService(list);
    }

    public static IEnumerable<Ioc> Eligible(IEnumerable<Ioc> iocs, IReadOnlyList<string> companyDomains) =>
        iocs.Where(i => i.Type is not IocType.Email and not IocType.Md5 and not IocType.Sha1)
            .Where(i => i.Type != IocType.Ip || !Analysis.DomainTools.IsPrivateIp(i.Value))
            .Where(i => i.Type != IocType.Domain || !companyDomains.Any(cd => Analysis.DomainTools.SameOrganization(cd, i.Value)));

    public async Task<List<ReputationResult>> LookupAllAsync(IEnumerable<Ioc> iocs, IReadOnlyList<string> companyDomains, IProgress<string>? progress, CancellationToken ct)
    {
        var results = new List<ReputationResult>();
        var queries = 0;
        foreach (var ioc in Eligible(iocs, companyDomains))
        {
            foreach (var p in Providers.Where(p => p.Supports(ioc.Type)))
            {
                ct.ThrowIfCancellationRequested();
                if (++queries > MaxQueries) return results;
                progress?.Report($"{p.Name}: {ioc.Defanged}");
                var r = await p.LookupAsync(ioc, ct).ConfigureAwait(false);
                results.Add(r);
                if (r.Status == RepStatus.Limit) return results;
            }
        }
        return results;
    }
}
