using System.Text.RegularExpressions;
using Crypton.Mail.Model;

namespace Crypton.Mail.Analysis;

public static partial class SenderAnalyzer
{
    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")] private static partial Regex EmailRe();

    public static IEnumerable<Finding> Check(ParsedMail mail, IReadOnlyList<AuthResult> auth, IReadOnlyList<string> companyDomains)
    {
        var forwarded = mail.Format == "iletilen";
        var fromDomain = DomainTools.DomainOf(mail.FromAddress);
        if (fromDomain == null)
        {
            if (forwarded) yield break;
            yield return new Finding(Area.Gonderici, 10, "From adresi yok veya ayrıştırılamadı.");
            yield break;
        }

        // Kimlik doğrulama sonuçları (sunucunun raporu)
        var primary = auth.Where(a => a.Source == "Authentication-Results").ToList();
        var set = primary.Count > 0 ? primary : auth.ToList();
        foreach (var method in new[] { "SPF", "DKIM", "DMARC" })
        {
            var rs = set.Where(a => a.Method == method).ToList();
            if (rs.Count == 0) continue;
            if (rs.Any(r => r.Status == AuthStatus.Pass)) continue;
            var worst = rs.FirstOrDefault(r => r.Status == AuthStatus.Fail) ?? rs.FirstOrDefault(r => r.Status == AuthStatus.SoftFail) ?? rs[0];
            var score = worst.Status switch
            {
                AuthStatus.Fail => method == "DMARC" ? 30 : 18,
                AuthStatus.SoftFail => 10,
                AuthStatus.None or AuthStatus.Neutral => 5,
                _ => 4,
            };
            yield return new Finding(Area.Kimlik, score, $"{method} = {worst.RawStatus} (sunucunun raporu{(worst.Domain != null ? ", alan: " + worst.Domain : "")}).");
        }
        if (auth.Count == 0 && !forwarded)
            yield return new Finding(Area.Kimlik, 3, "Kimlik doğrulama başlığı (Authentication-Results / Received-SPF) bulunamadı; SPF/DKIM/DMARC durumu bilinmiyor.");

        // DKIM imzası From alanıyla hizalı mı?
        var dkimPass = set.Where(a => a.Method == "DKIM" && a.Status == AuthStatus.Pass && a.Domain != null).ToList();
        if (dkimPass.Count > 0 && !dkimPass.Any(d => DomainTools.SameOrganization(d.Domain, fromDomain)))
            yield return new Finding(Area.Kimlik, 6, $"DKIM imzası geçerli ama From alanıyla hizalı değil (imza: {dkimPass[0].Domain}, From: {fromDomain}).");

        // Reply-To / Return-Path uyumsuzluğu
        var replyDomain = DomainTools.DomainOf(mail.ReplyTo);
        if (replyDomain != null && !DomainTools.SameOrganization(replyDomain, fromDomain))
            yield return new Finding(Area.Gonderici, DomainTools.Freemail.Contains(replyDomain) ? 18 : 12,
                $"Reply-To farklı bir alana gidiyor: {mail.ReplyTo} (From: {mail.FromAddress}). Yanıtlar başka birine ulaşır.");
        var rpDomain = DomainTools.DomainOf(mail.ReturnPath);
        if (rpDomain != null && !DomainTools.SameOrganization(rpDomain, fromDomain))
            yield return new Finding(Area.Gonderici, 4, $"Return-Path (zarf göndericisi) From ile farklı: {mail.ReturnPath}. Bülten servislerinde normal olabilir.");

        // Görünen ad sahteciliği
        if (mail.FromName is { } name)
        {
            foreach (Match m in EmailRe().Matches(name))
            {
                if (!m.Value.Equals(mail.FromAddress, StringComparison.OrdinalIgnoreCase))
                    yield return new Finding(Area.Gonderici, 22, $"Görünen ad başka bir e-posta adresi içeriyor: \"{name}\" ama gerçek adres {mail.FromAddress}.");
            }
            foreach (var cd in companyDomains)
            {
                var label = DomainTools.Registrable(cd).Split('.')[0];
                if (label.Length >= 3 && name.Contains(label, StringComparison.OrdinalIgnoreCase) && !DomainTools.SameOrganization(fromDomain, cd))
                    yield return new Finding(Area.Gonderici, DomainTools.Freemail.Contains(fromDomain) ? 25 : 15,
                        $"Görünen ad şirket adını içeriyor (\"{name}\") ama adres şirket dışından: {mail.FromAddress}.");
            }
        }

        // Benzer alan adı / punycode
        var look = DomainTools.LookalikeOf(fromDomain, companyDomains);
        if (look != null)
            yield return new Finding(Area.Gonderici, 35, $"Gönderici alan adı {fromDomain}, şirket alan adı {look} ile çok benzer (benzer alan adı / homoglif).");
        if (DomainTools.IsPunycode(fromDomain))
            yield return new Finding(Area.Gonderici, 15, $"Gönderici alan adı punycode (IDN): {fromDomain} → {DomainTools.ToUnicode(fromDomain)}.");
        if (DomainTools.HasMixedScript(fromDomain))
            yield return new Finding(Area.Gonderici, 30, $"Gönderici alan adında Latin ve Kiril/Yunan harfleri karışık: {DomainTools.ToUnicode(fromDomain)}.");

        // Dışarıdan gelip içeriden gibi görünen
        var isInternal = companyDomains.Any(cd => DomainTools.SameOrganization(cd, fromDomain));
        if (isInternal)
        {
            var dmarc = set.FirstOrDefault(a => a.Method == "DMARC");
            var spf = set.FirstOrDefault(a => a.Method == "SPF");
            if ((dmarc != null && dmarc.Status != AuthStatus.Pass) || (dmarc == null && spf != null && spf.Status is AuthStatus.Fail or AuthStatus.SoftFail))
                yield return new Finding(Area.Gonderici, 30, "Şirket içi alan adından geliyor gibi görünüyor ama kimlik doğrulama geçmedi: dışarıdan içeriyi taklit ediyor olabilir.");
            if (replyDomain != null && !companyDomains.Any(cd => DomainTools.SameOrganization(cd, replyDomain)))
                yield return new Finding(Area.Gonderici, 15, $"Şirket içi gönderici, ancak yanıtlar şirket dışına gidiyor: {mail.ReplyTo}.");
        }
        if (DomainTools.Freemail.Contains(fromDomain))
            yield return new Finding(Area.Gonderici, 0, $"Gönderici ücretsiz e-posta servisi kullanıyor ({fromDomain}).");
    }
}
