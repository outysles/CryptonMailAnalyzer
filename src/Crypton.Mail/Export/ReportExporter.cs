using System.Text;
using Crypton.Mail.Model;

namespace Crypton.Mail.Export;

/// <summary>IOC listesi (CSV / düz metin) ve olay kaydı için Markdown rapor üretir. E-posta gövdesi rapora konmaz.</summary>
public static class ReportExporter
{
    public static string IocText(IEnumerable<Ioc> iocs, bool defanged) =>
        string.Join(Environment.NewLine, iocs.Select(i => defanged ? i.Defanged : i.Value));

    public static string Csv(IEnumerable<Ioc> iocs)
    {
        var sb = new StringBuilder("type,value,defanged,context\r\n");
        foreach (var i in iocs)
            sb.Append(i.TypeText).Append(',').Append(Esc(i.Value)).Append(',').Append(Esc(i.Defanged)).Append(',').Append(Esc(i.Context)).Append("\r\n");
        return sb.ToString();
    }

    private static string Esc(string s)
    {
        // Hesap tablosu formül enjeksiyonunu önle.
        if (s.Length > 0 && "=+-@\t\r".Contains(s[0])) s = "'" + s;
        return s.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }

    private static string Md(string? s) => (s ?? "—").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    public static string Markdown(AnalysisResult r)
    {
        var m = r.Mail;
        var sb = new StringBuilder();
        sb.AppendLine("# E-posta analiz raporu — Crypton Mail Analyzer");
        sb.AppendLine();
        sb.AppendLine($"- **Dosya:** {Md(r.SourceName)} ({m.Format.ToUpperInvariant()})");
        sb.AppendLine($"- **Analiz zamanı:** {r.AnalyzedAt:yyyy-MM-dd HH:mm}");
        sb.AppendLine($"- **Karar:** {r.VerdictText} (puan {r.Score})");
        sb.AppendLine($"- **Konu:** {Md(m.Subject)}");
        sb.AppendLine($"- **From:** {Md(m.FromName)} <{Md(Ioc.Defang(m.FromAddress ?? "", IocType.Email))}>");
        if (m.ReplyTo != null) sb.AppendLine($"- **Reply-To:** {Md(Ioc.Defang(m.ReplyTo, IocType.Email))}");
        if (m.ReturnPath != null) sb.AppendLine($"- **Return-Path:** {Md(Ioc.Defang(m.ReturnPath, IocType.Email))}");
        sb.AppendLine($"- **Date:** {m.Date?.ToString("yyyy-MM-dd HH:mm:ss zzz") ?? "—"}");
        sb.AppendLine($"- **Message-ID:** {Md(m.MessageId)}");
        sb.AppendLine();
        sb.AppendLine("> " + r.VerdictExplanation);
        sb.AppendLine();
        sb.AppendLine("## Gerekçeler");
        if (r.Findings.Count == 0) sb.AppendLine("Bilinen risk göstergesi bulunamadı.");
        foreach (var f in r.Findings) sb.AppendLine($"- [{f.Level}, +{f.Score}] {f.AreaText}: {Md(DefangText(f.Text))}");
        sb.AppendLine();
        sb.AppendLine("## Kimlik doğrulama (alıcı sunucunun raporu, yerelde doğrulanmadı)");
        if (r.Auth.Count == 0) sb.AppendLine("Başlık yok.");
        foreach (var a in r.Auth) sb.AppendLine($"- {a.Method}: {a.StatusText} {(a.Domain != null ? "(" + a.Domain + ")" : "")} — {a.Source}");
        sb.AppendLine();
        sb.AppendLine("## Received zinciri");
        sb.AppendLine("| # | Zaman | From | By | IP | Gecikme |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var h in r.Hops) sb.AppendLine($"| {h.Index} | {h.TimeText} | {Md(h.From)} | {Md(h.By)} | {Md(h.IpsText)} | {h.DelayText} |");
        sb.AppendLine();
        sb.AppendLine("## Ekler");
        if (r.Attachments.Count == 0) sb.AppendLine("Ek yok.");
        foreach (var a in r.Attachments)
        {
            sb.AppendLine($"- **{Md(a.FileName)}** ({a.SizeText}, bildirilen: {a.DeclaredType}, gerçek: {a.DetectedType})");
            sb.AppendLine($"  - SHA-256: `{a.Sha256}`");
            sb.AppendLine($"  - SHA-1: `{a.Sha1}` · MD5: `{a.Md5}`");
            if (a.Flags.Count > 0) sb.AppendLine($"  - Bulgular: {Md(a.FlagsText)}");
            if (a.InnerFiles.Count > 0) sb.AppendLine($"  - Arşiv içeriği: {Md(string.Join(", ", a.InnerFiles))}");
        }
        sb.AppendLine();
        sb.AppendLine("## IOC (zararsızlaştırılmış)");
        sb.AppendLine("```");
        foreach (var i in r.Iocs) sb.AppendLine($"{i.TypeText,-7} {i.Defanged}");
        sb.AppendLine("```");
        if (r.Nested.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("## Ekli iletiler");
            foreach (var n in r.Nested) sb.AppendLine($"- {Md(n.SourceName)}: {n.VerdictText} (puan {n.Score}), {n.Findings.Count} bulgu");
        }
        sb.AppendLine();
        sb.AppendLine("_Not: Bu rapor sezgisel denetimlere dayanır. \"Bulgu yok\" sonucu e-postanın güvenli olduğu anlamına gelmez._");
        return sb.ToString();
    }

    /// <summary>Rapor metnindeki URL'leri tıklanamaz hale getirir.</summary>
    public static string DefangText(string s) =>
        System.Text.RegularExpressions.Regex.Replace(s, @"(?i)\b(https?|ftp)://[^\s]+", m => Ioc.Defang(m.Value, IocType.Url));
}
