namespace Crypton.Mail.Model;

public enum Verdict { BulguYok, Dusuk, Orta, Yuksek }

public enum Area { Gonderici, Kimlik, Received, Link, Ek, Icerik, IcIceMesaj, VeriSizdirma }

/// <summary>Tek bir risk göstergesi. Puan, karar hesabında ağırlık olarak kullanılır (0 = yalnızca bilgi).</summary>
public sealed record Finding(Area Area, int Score, string Text)
{
    public string AreaText => Area switch
    {
        Area.Gonderici => "Gönderici",
        Area.Kimlik => "Kimlik doğrulama",
        Area.Received => "Received zinciri",
        Area.Link => "Link",
        Area.Ek => "Ek",
        Area.Icerik => "İçerik",
        Area.VeriSizdirma => "Veri sızdırma (DLP)",
        _ => "İç içe mesaj",
    };
    public string Level => Score >= 30 ? "Yüksek" : Score >= 12 ? "Orta" : Score > 0 ? "Düşük" : "Bilgi";
}

public sealed record HeaderItem(string Name, string Value);

public sealed class RawAttachment
{
    public required string FileName { get; init; }
    public string ContentType { get; init; } = "application/octet-stream";
    public required byte[] Data { get; init; }
}

/// <summary>.eml ve .msg dosyalarının ortak, ayrıştırılmış hali.</summary>
public sealed class ParsedMail
{
    public string Format { get; init; } = "eml";
    public List<HeaderItem> Headers { get; } = new();
    public string RawHeaders { get; set; } = "";
    public string? FromAddress { get; set; }
    public string? FromName { get; set; }
    public string? ReplyTo { get; set; }
    public string? ReturnPath { get; set; }
    public string? Sender { get; set; }
    public List<string> To { get; } = new();
    public string? Subject { get; set; }
    public DateTimeOffset? Date { get; set; }
    public string? MessageId { get; set; }
    public string? TextBody { get; set; }
    public string? HtmlBody { get; set; }
    public List<RawAttachment> Attachments { get; } = new();
    /// <summary>Ek olarak gelen e-postalar (eml/msg) — ham içerik ve görünen ad.</summary>
    public List<(string Name, byte[] Data, bool IsMsg)> EmbeddedMessages { get; } = new();

    public IEnumerable<string> HeaderValues(string name) =>
        Headers.Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value);
}

public enum AuthStatus { Yok, Pass, Fail, SoftFail, Neutral, None, TempError, PermError, Diger }

public sealed record AuthResult(string Method, AuthStatus Status, string RawStatus, string? Domain, string Source)
{
    public string StatusText => RawStatus.Length == 0 ? "—" : RawStatus;
}

public sealed record Hop(int Index, string? From, string? By, string? With, IReadOnlyList<string> Ips, DateTimeOffset? Time, TimeSpan? Delay, string Raw)
{
    public string TimeText => Time?.ToString("yyyy-MM-dd HH:mm:ss zzz") ?? "—";
    public string DelayText => Delay == null ? "—" : Delay.Value.TotalSeconds < 0 ? "geri (" + (-Delay.Value).ToString(@"hh\:mm\:ss") + ")" : Delay.Value.ToString(@"d\.hh\:mm\:ss");
    public string IpsText => string.Join(", ", Ips);
}

public sealed class LinkInfo
{
    public required string Url { get; init; }
    public string? DisplayText { get; init; }
    public string Source { get; init; } = "metin";
    public string? Host { get; set; }
    public List<string> Flags { get; } = new();
    public string FlagsText => string.Join("; ", Flags);
}

public sealed class AttachmentInfo
{
    public required string FileName { get; init; }
    public required string DeclaredType { get; init; }
    public long Size { get; init; }
    public string Sha256 { get; init; } = "";
    public string Sha1 { get; init; } = "";
    public string Md5 { get; init; } = "";
    public string DetectedType { get; set; } = "bilinmiyor";
    public List<string> Flags { get; } = new();
    public List<string> InnerFiles { get; } = new();
    public string FlagsText => string.Join("; ", Flags);
    public string SizeText => Size < 1024 ? Size + " B" : Size < 1024 * 1024 ? (Size / 1024.0).ToString("0.0") + " KB" : (Size / 1048576.0).ToString("0.0") + " MB";
    /// <summary>"Eki kaydet" için bellekteki veri; diske yalnızca kullanıcı açıkça isterse yazılır.</summary>
    public byte[]? Data { get; init; }
}

public enum IocType { Url, Domain, Ip, Email, Sha256, Sha1, Md5 }

public sealed record Ioc(IocType Type, string Value, string Context)
{
    public string Defanged => Ioc.Defang(Value, Type);
    public string TypeText => Type.ToString().ToUpperInvariant();

    public static string Defang(string value, IocType type) => type switch
    {
        IocType.Sha256 or IocType.Sha1 or IocType.Md5 => value,
        IocType.Email => value.Replace("@", "[@]").Replace(".", "[.]"),
        _ => value.Replace("https://", "hxxps://", StringComparison.OrdinalIgnoreCase)
                  .Replace("http://", "hxxp://", StringComparison.OrdinalIgnoreCase)
                  .Replace("ftp://", "fxp://", StringComparison.OrdinalIgnoreCase)
                  .Replace(".", "[.]"),
    };
}

public sealed class AnalysisResult
{
    public required string SourceName { get; init; }
    public required ParsedMail Mail { get; init; }
    public int Depth { get; init; }
    public List<Finding> Findings { get; } = new();
    public List<AuthResult> Auth { get; } = new();
    public List<Hop> Hops { get; } = new();
    public List<LinkInfo> Links { get; } = new();
    public List<AttachmentInfo> Attachments { get; } = new();
    public List<AnalysisResult> Nested { get; } = new();
    public List<Ioc> Iocs { get; } = new();
    public int Score { get; set; }
    public Verdict Verdict { get; set; }
    public DateTime AnalyzedAt { get; init; } = DateTime.Now;

    public string VerdictText => Verdict switch
    {
        Verdict.Yuksek => "Yüksek risk",
        Verdict.Orta => "Orta risk",
        Verdict.Dusuk => "Düşük risk",
        _ => "Bulgu yok",
    };

    /// <summary>Veri sızdırma (DLP) dışındaki göstergelerin toplamı: oltalama/zararlı içerik puanı.</summary>
    public int PhishingScore => Findings.Where(f => f.Area != Area.VeriSizdirma).Sum(f => f.Score);
    public bool HasDlpSignal => Findings.Any(f => f.Area == Area.VeriSizdirma && f.Score > 0);
    public bool DlpIsMainSignal => HasDlpSignal && PhishingScore < 25
                                   && Findings.Where(f => f.Area == Area.VeriSizdirma).Max(f => f.Score) >= Findings.Where(f => f.Area != Area.VeriSizdirma).DefaultIfEmpty().Max(f => f?.Score ?? 0);

    public string VerdictExplanation => Verdict == Verdict.BulguYok
        ? "Bilinen risk göstergesi bulunamadı. Bu, e-postanın zararsız olduğu anlamına gelmez; yalnızca bu aracın denetimleri bir şey yakalamadı."
        : DlpIsMainSignal
        ? "Oltalama göstergesi düşük; olası veri sızdırma sinyali var. Puan " + Score + " (oltalama göstergeleri " + PhishingScore + "). Kullanıcıyla doğrulayın ve dosya aktarım servisindeki hesap geçmişini kontrol edin. Karar sezgiseldir; son değerlendirme analiste aittir."
        : "Puan " + Score + ". Gerekçeler aşağıda ağırlıklarıyla listelenmiştir. Karar sezgiseldir; son değerlendirme analiste aittir.";

    public IEnumerable<AnalysisResult> SelfAndNested()
    {
        yield return this;
        foreach (var n in Nested)
            foreach (var x in n.SelfAndNested()) yield return x;
    }
}
