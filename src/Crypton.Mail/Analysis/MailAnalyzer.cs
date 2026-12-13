using Crypton.Mail.Model;
using Crypton.Mail.Parsing;

namespace Crypton.Mail.Analysis;

public sealed class AnalyzerOptions
{
    public IReadOnlyList<string> CompanyDomains { get; init; } = Array.Empty<string>();
    public int MaxDepth { get; init; } = 3;
}

/// <summary>Tüm denetimleri çalıştırır, iç içe iletileri derinlik sınırıyla analiz eder ve kararı hesaplar.</summary>
public static class MailAnalyzer
{
    public static AnalysisResult AnalyzeFile(string path, AnalyzerOptions options) =>
        Analyze(MailLoader.LoadFile(path), Path.GetFileName(path), options);

    public static AnalysisResult AnalyzeBytes(byte[] data, string name, bool isMsg, AnalyzerOptions options) =>
        Analyze(MailLoader.Load(data, isMsg), name, options);

    public static AnalysisResult Analyze(ParsedMail mail, string name, AnalyzerOptions options, int depth = 0)
    {
        var r = new AnalysisResult { SourceName = name, Mail = mail, Depth = depth };
        var domains = options.CompanyDomains;

        r.Auth.AddRange(AuthResultsParser.Parse(mail));
        r.Findings.AddRange(SenderAnalyzer.Check(mail, r.Auth, domains));

        r.Hops.AddRange(ReceivedParser.Parse(mail));
        if (depth == 0 || r.Hops.Count > 0) r.Findings.AddRange(ReceivedParser.Check(r.Hops, mail.Date));

        // Gövdeye iletilmiş asıl ileti varsa, iletenin kendi metni ile asıl ileti ayrı analiz edilir.
        var fwd = depth + 1 <= options.MaxDepth ? InlineForward.Find(mail) : null;
        var own = fwd == null ? mail : new ParsedMail { Format = mail.Format, FromAddress = mail.FromAddress, TextBody = fwd.HeadText, HtmlBody = fwd.HeadHtml };
        if (fwd != null) own.Attachments.AddRange(mail.Attachments);

        r.Links.AddRange(LinkAnalyzer.Extract(own));
        r.Findings.AddRange(LinkAnalyzer.Check(r.Links, domains, DomainTools.DomainOf(mail.FromAddress)));
        r.Findings.AddRange(DlpAnalyzer.Check(own, domains));
        r.Findings.AddRange(ContentAnalyzer.Check(ContentAnalyzer.BodyText(own)));

        if (fwd != null)
        {
            var inner = Analyze(fwd.Inner, "İletilen ileti: " + (fwd.Inner.Subject ?? "(konu yok)"), options, depth + 1);
            r.Nested.Add(inner);
            var who = fwd.Inner.FromAddress ?? fwd.Inner.FromName ?? "bilinmiyor";
            r.Findings.Add(new Finding(Area.IcIceMesaj, 0, $"Gövdede iletilmiş bir ileti bulundu (asıl gönderici: {who}); asıl ileti ayrıca analiz edildi."));
            foreach (var f in inner.Findings) r.Findings.Add(f with { Text = "[İletilen ileti] " + f.Text });
            r.Links.AddRange(inner.Links);
        }

        foreach (var a in mail.Attachments)
        {
            var (info, findings) = AttachmentAnalyzer.Analyze(a);
            r.Attachments.Add(info);
            r.Findings.AddRange(findings);
        }

        foreach (var (embName, data, isMsg) in mail.EmbeddedMessages)
        {
            if (depth + 1 > options.MaxDepth)
            {
                r.Findings.Add(new Finding(Area.IcIceMesaj, 5, $"İç içe ileti derinlik sınırı ({options.MaxDepth}) aşıldı; \"{embName}\" incelenmedi."));
                continue;
            }
            try
            {
                var nested = Analyze(MailLoader.Load(data, isMsg), embName, options, depth + 1);
                r.Nested.Add(nested);
                if (nested.Score > 0)
                    r.Findings.Add(new Finding(Area.IcIceMesaj, Math.Min(nested.Score, 60), $"Ekli ileti \"{embName}\": {nested.VerdictText.ToLowerInvariant()} (puan {nested.Score})."));
            }
            catch (MailLoadException ex)
            {
                r.Findings.Add(new Finding(Area.IcIceMesaj, 4, $"Ekli ileti \"{embName}\" ayrıştırılamadı: {ex.Message}"));
            }
        }

        Score(r);
        CollectIocs(r);
        return r;
    }

    public static void Score(AnalysisResult r)
    {
        r.Findings.Sort((a, b) => b.Score.CompareTo(a.Score));
        var total = r.Findings.Sum(f => f.Score);
        var max = r.Findings.Count == 0 ? 0 : r.Findings.Max(f => f.Score);
        r.Score = total;
        r.Verdict = total >= 60 || max >= 40 ? Verdict.Yuksek
                  : total >= 25 ? Verdict.Orta
                  : total > 0 ? Verdict.Dusuk
                  : Verdict.BulguYok;
    }

    public static void CollectIocs(AnalysisResult r)
    {
        var seen = new HashSet<(IocType, string)>();
        void Add(IocType t, string? v, string ctx)
        {
            if (string.IsNullOrWhiteSpace(v)) return;
            if (seen.Add((t, v.ToLowerInvariant()))) r.Iocs.Add(new Ioc(t, v, ctx));
        }
        foreach (var x in r.SelfAndNested())
        {
            var prefix = x.Depth > 0 ? $"[ekli ileti: {x.SourceName}] " : "";
            var m = x.Mail;
            Add(IocType.Email, m.FromAddress, prefix + "From");
            if (m.ReplyTo != null && !m.ReplyTo.Equals(m.FromAddress, StringComparison.OrdinalIgnoreCase)) Add(IocType.Email, m.ReplyTo, prefix + "Reply-To");
            if (m.ReturnPath != null && !m.ReturnPath.Equals(m.FromAddress, StringComparison.OrdinalIgnoreCase)) Add(IocType.Email, m.ReturnPath, prefix + "Return-Path");
            Add(IocType.Domain, DomainTools.DomainOf(m.FromAddress), prefix + "Gönderici alan adı");
            foreach (var h in x.Hops)
                foreach (var ip in h.Ips.Where(ip => !DomainTools.IsPrivateIp(ip)))
                    Add(IocType.Ip, ip, prefix + $"Received adım {h.Index}");
            foreach (var l in x.Links)
            {
                if (l.Host == null) continue;
                Add(IocType.Url, l.Url, prefix + "Link" + (l.Flags.Count > 0 ? " (" + l.FlagsText + ")" : ""));
                Add(DomainTools.IsIp(l.Host) ? IocType.Ip : IocType.Domain, l.Host, prefix + "Link hostu");
            }
            foreach (var a in x.Attachments)
            {
                Add(IocType.Sha256, a.Sha256, prefix + a.FileName);
                Add(IocType.Sha1, a.Sha1, prefix + a.FileName);
                Add(IocType.Md5, a.Md5, prefix + a.FileName);
            }
        }
    }
}
