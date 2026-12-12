using System.Text;
using Crypton.Mail.Model;
using MimeKit;

namespace Crypton.Mail.Parsing;

public sealed class MailLoadException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>.eml (MimeKit) ve .msg (MsgReader) dosyalarını tamamen çevrimdışı, bellekte ayrıştırır. Diske hiçbir şey yazılmaz.</summary>
public static class MailLoader
{
    public const long MaxFileSize = 50L * 1024 * 1024;

    // Outlook .msg gövdeleri Windows-1252/1254 gibi kod sayfalarıyla gelir; .NET bunları varsayılan olarak tanımaz.
    static MailLoader() => System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);

    public static bool IsSupported(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".eml" or ".msg";
    }

    public static ParsedMail LoadFile(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new MailLoadException("Dosya bulunamadı.");
        if (info.Length > MaxFileSize) throw new MailLoadException($"Dosya çok büyük ({info.Length / 1048576} MB). Üst sınır {MaxFileSize / 1048576} MB.");
        var data = File.ReadAllBytes(path);
        return Load(data, Path.GetExtension(path).Equals(".msg", StringComparison.OrdinalIgnoreCase) || LooksLikeMsg(data));
    }

    /// <summary>OLE bileşik dosya imzası (.msg).</summary>
    public static bool LooksLikeMsg(ReadOnlySpan<byte> data) =>
        data.Length >= 8 && data[..8].SequenceEqual(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 });

    public static ParsedMail Load(byte[] data, bool isMsg)
    {
        if (data.LongLength > MaxFileSize) throw new MailLoadException("İleti boyut sınırını aşıyor.");
        try
        {
            return isMsg ? LoadMsg(data) : LoadEml(data);
        }
        catch (MailLoadException) { throw; }
        catch (Exception ex)
        {
            throw new MailLoadException(isMsg ? "MSG dosyası ayrıştırılamadı (bozuk veya desteklenmeyen biçim)." : "EML dosyası ayrıştırılamadı.", ex);
        }
    }

    public static ParsedMail LoadEml(byte[] data)
    {
        using var ms = new MemoryStream(data, writable: false);
        var msg = MimeMessage.Load(ms);
        var mail = new ParsedMail { Format = "eml" };
        FillHeaders(mail, msg.Headers);
        var from = msg.From.Mailboxes.FirstOrDefault();
        mail.FromAddress = from?.Address;
        mail.FromName = string.IsNullOrWhiteSpace(from?.Name) ? null : from!.Name;
        mail.ReplyTo = msg.ReplyTo.Mailboxes.FirstOrDefault()?.Address;
        mail.Sender = msg.Sender?.Address;
        mail.To.AddRange(msg.To.Mailboxes.Select(m => m.Address));
        mail.Subject = msg.Subject;
        mail.Date = msg.Date == DateTimeOffset.MinValue ? null : msg.Date;
        mail.MessageId = msg.MessageId;
        mail.TextBody = msg.TextBody;
        mail.HtmlBody = msg.HtmlBody;
        if (msg.Body != null) Walk(msg.Body, mail);
        return mail;
    }

    private static void FillHeaders(ParsedMail mail, HeaderList headers)
    {
        var raw = new StringBuilder();
        foreach (var h in headers)
        {
            mail.Headers.Add(new HeaderItem(h.Field, h.Value.Trim()));
            raw.Append(h.Field).Append(": ").Append(h.Value.Trim()).Append('\n');
        }
        mail.RawHeaders = raw.ToString();
        var rp = mail.HeaderValues("Return-Path").FirstOrDefault();
        if (rp != null) mail.ReturnPath = rp.Trim().Trim('<', '>').Trim();
    }

    private static void Walk(MimeEntity entity, ParsedMail mail)
    {
        switch (entity)
        {
            case Multipart mp:
                foreach (var child in mp) Walk(child, mail);
                break;
            case MessagePart { Message: not null } part:
                using (var ms = new MemoryStream())
                {
                    part.Message.WriteTo(ms);
                    var name = part.ContentDisposition?.FileName ?? part.ContentType.Name ?? (part.Message.Subject ?? "ekli-ileti") + ".eml";
                    mail.EmbeddedMessages.Add((name, ms.ToArray(), false));
                }
                break;
            case MimePart part:
                var isBody = !part.IsAttachment && part.FileName == null && part.ContentType.MediaType.Equals("text", StringComparison.OrdinalIgnoreCase);
                if (isBody || part.Content == null) break;
                using (var ms = new MemoryStream())
                {
                    part.Content.DecodeTo(ms);
                    if (ms.Length > MaxFileSize) break;
                    var data = ms.ToArray();
                    var fileName = part.FileName ?? "adsiz-ek";
                    if (fileName.EndsWith(".msg", StringComparison.OrdinalIgnoreCase) && LooksLikeMsg(data))
                        mail.EmbeddedMessages.Add((fileName, data, true));
                    else if (fileName.EndsWith(".eml", StringComparison.OrdinalIgnoreCase))
                        mail.EmbeddedMessages.Add((fileName, data, false));
                    mail.Attachments.Add(new RawAttachment { FileName = fileName, ContentType = part.ContentType.MimeType, Data = data });
                }
                break;
        }
    }

    public static ParsedMail LoadMsg(byte[] data)
    {
        using var ms = new MemoryStream(data, writable: false);
        using var msg = new MsgReader.Outlook.Storage.Message(ms);
        var mail = new ParsedMail { Format = "msg" };
        var transport = msg.TransportMessageHeaders;
        if (!string.IsNullOrWhiteSpace(transport))
        {
            using var hs = new MemoryStream(Encoding.UTF8.GetBytes(transport.TrimEnd() + "\r\n\r\n"));
            FillHeaders(mail, HeaderList.Load(hs));
        }
        // Başlıklardaki From tercih edilir (MSG'nin MAPI göndericisi bazen yalnızca görünen addır).
        var hdrFrom = mail.HeaderValues("From").FirstOrDefault();
        if (hdrFrom != null && InternetAddressList.TryParse(hdrFrom, out var list) && list.Mailboxes.FirstOrDefault() is { } mb)
        {
            mail.FromAddress = mb.Address;
            mail.FromName = string.IsNullOrWhiteSpace(mb.Name) ? null : mb.Name;
        }
        else
        {
            mail.FromAddress = msg.Sender?.Email;
            mail.FromName = msg.Sender?.DisplayName;
        }
        var rt = mail.HeaderValues("Reply-To").FirstOrDefault();
        if (rt != null && InternetAddressList.TryParse(rt, out var rtl)) mail.ReplyTo = rtl.Mailboxes.FirstOrDefault()?.Address;
        mail.To.AddRange(msg.Recipients.Where(r => r.Email != null).Select(r => r.Email!));
        mail.Subject = msg.Subject;
        mail.Date = msg.SentOn;
        mail.MessageId = mail.HeaderValues("Message-ID").FirstOrDefault();
        mail.TextBody = msg.BodyText;
        try { mail.HtmlBody = msg.BodyHtml; } catch (Exception) { /* RTF'den HTML dönüşümü başarısız olabilir; metin gövdesi yeterli */ }

        foreach (var a in msg.Attachments)
        {
            switch (a)
            {
                case MsgReader.Outlook.Storage.Attachment att when att.Data != null:
                    var name = att.FileName ?? "adsiz-ek";
                    if (name.EndsWith(".eml", StringComparison.OrdinalIgnoreCase)) mail.EmbeddedMessages.Add((name, att.Data, false));
                    mail.Attachments.Add(new RawAttachment { FileName = name, ContentType = att.MimeType ?? "application/octet-stream", Data = att.Data });
                    break;
                case MsgReader.Outlook.Storage.Message inner:
                    using (var buf = new MemoryStream())
                    {
                        inner.Save(buf);
                        mail.EmbeddedMessages.Add(((inner.Subject ?? "ekli-ileti") + ".msg", buf.ToArray(), true));
                    }
                    break;
            }
        }
        return mail;
    }
}
