using System.IO.Compression;
using System.Text;

namespace Crypton.Mail.Tests;

/// <summary>Kodla üretilen sentetik örnekler. Gerçek zararlı içerik yoktur.</summary>
internal static class Samples
{
    public static readonly string[] Company = { "crypton.com.tr" };

    public static byte[] Eml(string headers, string body) =>
        Encoding.UTF8.GetBytes(headers.Replace("\r\n", "\n").Replace("\n", "\r\n").TrimEnd() + "\r\n\r\n" + body.Replace("\r\n", "\n").Replace("\n", "\r\n"));

    public const string CleanHeaders = """
        Received: from mail.crypton.com.tr (mail.crypton.com.tr [203.0.113.10]) by mx.crypton.com.tr with ESMTPS; Mon, 7 Dec 2026 10:00:05 +0300
        Received: from laptop (unknown [192.168.1.20]) by mail.crypton.com.tr with ESMTPSA; Mon, 7 Dec 2026 10:00:00 +0300
        Authentication-Results: mx.crypton.com.tr; spf=pass smtp.mailfrom=ayse@crypton.com.tr; dkim=pass header.d=crypton.com.tr; dmarc=pass header.from=crypton.com.tr
        From: Ayse Yilmaz <ayse@crypton.com.tr>
        To: ali@crypton.com.tr
        Subject: Toplanti notlari
        Date: Mon, 7 Dec 2026 09:59:58 +0300
        Message-ID: <abc@crypton.com.tr>
        MIME-Version: 1.0
        Content-Type: text/plain; charset=utf-8
        """;

    public static string Multipart(string headers, string boundary, params string[] parts)
    {
        var sb = new StringBuilder(headers.TrimEnd()).Append("\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"").Append(boundary).Append("\"\n\n");
        foreach (var p in parts) sb.Append("--").Append(boundary).Append('\n').Append(p.TrimEnd()).Append("\n\n");
        sb.Append("--").Append(boundary).Append("--\n");
        return sb.ToString();
    }

    public static string Attachment(string name, string contentType, byte[] data) =>
        $"Content-Type: {contentType}; name=\"{name}\"\nContent-Disposition: attachment; filename=\"{name}\"\nContent-Transfer-Encoding: base64\n\n" +
        Convert.ToBase64String(data, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n");

    public static byte[] Zip(params (string Name, string Content)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
            foreach (var (n, c) in entries)
            {
                using var w = new StreamWriter(zip.CreateEntry(n).Open());
                w.Write(c);
            }
        return ms.ToArray();
    }

    public static byte[] FakePe() => Encoding.ASCII.GetBytes("MZ\x90\0this is not a real program, just two magic bytes").Concat(new byte[64]).ToArray();
}
