using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Crypton.Mail.Model;

namespace Crypton.Mail.Analysis;

/// <summary>Ekleri yalnızca bellekte inceler: karma, gerçek tür (sihirli baytlar), riskli türler, makro, PDF eylemleri, arşiv içeriği. Hiçbir ek çalıştırılmaz veya diske açılmaz.</summary>
public static class AttachmentAnalyzer
{
    public static readonly HashSet<string> RiskyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".msp", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".hta", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".one", ".onepkg", ".jar", ".reg", ".chm", ".application",
        ".appx", ".msix", ".appinstaller", ".scf", ".url", ".library-ms", ".settingcontent-ms", ".xll", ".iqy", ".slk", ".gadget", ".svg",
    };
    public static readonly HashSet<string> HtmlExtensions = new(StringComparer.OrdinalIgnoreCase) { ".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml" };
    public static readonly HashSet<string> MacroExtensions = new(StringComparer.OrdinalIgnoreCase) { ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".ppsm", ".xlam", ".ppam", ".xlsb" };
    public static readonly HashSet<string> ArchiveExtensions = new(StringComparer.OrdinalIgnoreCase) { ".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".ace", ".arj", ".xz", ".bz2" };
    private static readonly HashSet<string> DocLike = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".rtf", ".csv", ".odt", ".zip", ".html", ".htm" };

    public static (AttachmentInfo Info, List<Finding> Findings) Analyze(RawAttachment a)
    {
        var data = a.Data;
        var info = new AttachmentInfo
        {
            FileName = a.FileName,
            DeclaredType = a.ContentType,
            Size = data.LongLength,
            Sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(),
            Sha1 = Convert.ToHexString(SHA1.HashData(data)).ToLowerInvariant(),
            Md5 = Convert.ToHexString(MD5.HashData(data)).ToLowerInvariant(),
            Data = data,
        };
        var findings = new List<Finding>();
        void Flag(int score, string flag, string text)
        {
            info.Flags.Add(flag);
            findings.Add(new Finding(Area.Ek, score, $"{a.FileName}: {text}"));
        }

        var detected = DetectType(data);
        info.DetectedType = detected.Description;
        var name = a.FileName.Trim().TrimEnd('.', ' ');
        var ext = Path.GetExtension(name).ToLowerInvariant();

        // Çift uzantı: fatura.pdf.exe, "belge.pdf      .js"
        var inner = Path.GetExtension(Path.GetFileNameWithoutExtension(name)).ToLowerInvariant();
        if (inner.Length > 1 && DocLike.Contains(inner) && (RiskyExtensions.Contains(ext) || HtmlExtensions.Contains(ext)))
            Flag(35, "çift uzantı", $"çift uzantı ({inner}{ext}); belge gibi görünen çalıştırılabilir/script.");
        if (name.Contains('\u202E'))
            Flag(40, "RTLO karakteri", "dosya adında sağdan sola yazım (RTLO) karakteri var; uzantı gizleniyor.");
        if (System.Text.RegularExpressions.Regex.IsMatch(name, @"\s{5,}\."))
            Flag(20, "boşlukla gizlenmiş uzantı", "dosya adında uzantıyı gizlemek için çok sayıda boşluk var.");

        if (RiskyExtensions.Contains(ext))
            Flag(ext is ".svg" or ".url" ? 15 : 30, "riskli tür", $"riskli dosya türü ({ext}).");
        if (HtmlExtensions.Contains(ext) || detected.Kind == "html")
            Flag(18, "HTML eki", "HTML eki; sahte giriş sayfaları sık bu yolla gönderilir.");
        if (detected.Kind == "pe" && !RiskyExtensions.Contains(ext))
            Flag(40, "gizli çalıştırılabilir", $"içerik Windows çalıştırılabilir dosyası (PE) ama uzantı {(ext.Length == 0 ? "yok" : ext)}.");

        // Bildirilen tür / uzantı ile gerçek tür uyumsuzluğu
        if (detected.Extensions.Length > 0 && ext.Length > 0 && !detected.Extensions.Contains(ext) && detected.Kind != "pe")
            Flag(12, "tür uyumsuzluğu", $"uzantı {ext} ama içerik {detected.Description}.");

        if (MacroExtensions.Contains(ext))
            Flag(20, "makro destekli Office", $"makro destekli Office biçimi ({ext}).");

        if (detected.Kind == "zip")
            AnalyzeZip(data, info, Flag);
        else if (detected.Kind == "ole" && HasOleVba(data))
            Flag(30, "VBA makrosu", "OLE belgesinde VBA makro akışı bulundu.");
        else if (detected.Kind == "pdf")
            AnalyzePdf(data, Flag);
        else if (detected.Kind is "rar" or "7z" or "gzip" or "cab")
            Flag(8, "arşiv (içerik incelenmedi)", $"{detected.Description} arşivi; içeriği bu araçla listelenemiyor.");
        else if (detected.Kind == "iso")
            Flag(30, "disk görüntüsü", "ISO/disk görüntüsü; Mark-of-the-Web korumasını atlatmak için kullanılır.");
        else if (detected.Kind == "rtf" && Encoding.ASCII.GetString(data, 0, Math.Min(data.Length, 1_000_000)).Contains("\\objdata", StringComparison.OrdinalIgnoreCase))
            Flag(25, "RTF gömülü nesne", "RTF içinde gömülü OLE nesnesi (objdata) var.");

        return (info, findings);
    }

    public sealed record FileType(string Kind, string Description, string[] Extensions);

    public static FileType DetectType(byte[] d)
    {
        bool Starts(params byte[] sig) => d.Length >= sig.Length && d.AsSpan(0, sig.Length).SequenceEqual(sig);
        if (Starts(0x4D, 0x5A)) return new("pe", "Windows çalıştırılabilir (PE)", new[] { ".exe", ".dll", ".scr", ".com", ".cpl", ".sys" });
        if (Starts(0x50, 0x4B, 0x03, 0x04) || Starts(0x50, 0x4B, 0x05, 0x06)) return new("zip", "ZIP / OOXML", new[] { ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".jar", ".odt", ".ods", ".odp", ".apk", ".appx", ".msix", ".vsdx", ".xlam", ".ppsm", ".potm", ".ppam", ".xlsb", ".epub", ".kmz", ".nupkg" });
        if (Starts(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) return new("ole", "OLE bileşik belge (eski Office/MSG)", new[] { ".doc", ".xls", ".ppt", ".msg", ".msi", ".dot", ".xlt", ".pub", ".vsd", ".one" });
        if (Starts(0x25, 0x50, 0x44, 0x46)) return new("pdf", "PDF", new[] { ".pdf" });
        if (Starts(0x52, 0x61, 0x72, 0x21)) return new("rar", "RAR", new[] { ".rar" });
        if (Starts(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) return new("7z", "7-Zip", new[] { ".7z" });
        if (Starts(0x1F, 0x8B)) return new("gzip", "GZIP", new[] { ".gz", ".tgz" });
        if (Starts(0x4D, 0x53, 0x43, 0x46)) return new("cab", "CAB", new[] { ".cab" });
        if (Starts(0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00)) return new("lnk", "Windows kısayolu (LNK)", new[] { ".lnk" });
        if (d.Length > 0x8006 && d.AsSpan(0x8001, 5).SequenceEqual("CD001"u8)) return new("iso", "ISO 9660 disk görüntüsü", new[] { ".iso", ".img" });
        if (Starts(0x89, 0x50, 0x4E, 0x47)) return new("png", "PNG resmi", new[] { ".png" });
        if (Starts(0xFF, 0xD8, 0xFF)) return new("jpeg", "JPEG resmi", new[] { ".jpg", ".jpeg", ".jfif" });
        if (Starts(0x47, 0x49, 0x46, 0x38)) return new("gif", "GIF resmi", new[] { ".gif" });
        if (Starts(0x7B, 0x5C, 0x72, 0x74, 0x66)) return new("rtf", "RTF", new[] { ".rtf", ".doc" });
        if (Starts(0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D)) return new("one", "OneNote", new[] { ".one" });
        var head = Encoding.ASCII.GetString(d, 0, Math.Min(d.Length, 1024)).TrimStart('\uFEFF', ' ', '\r', '\n', '\t').ToLowerInvariant();
        if (head.StartsWith("<!doctype html") || head.StartsWith("<html") || head.Contains("<script") || (head.StartsWith("<") && head.Contains("<body")))
            return new("html", "HTML", new[] { ".html", ".htm", ".shtml", ".xhtml", ".svg", ".mht" });
        if (head.StartsWith("<svg") || (head.StartsWith("<?xml") && head.Contains("<svg"))) return new("svg", "SVG", new[] { ".svg" });
        return new("unknown", "bilinmiyor / metin", Array.Empty<string>());
    }

    public static bool HasOleVba(byte[] data)
    {
        // Akış adları OLE dizininde UTF-16LE olarak tutulur.
        return IndexOf(data, Encoding.Unicode.GetBytes("_VBA_PROJECT")) >= 0 || IndexOf(data, Encoding.Unicode.GetBytes("Macros")) >= 0;
    }

    private static void AnalyzePdf(byte[] data, Action<int, string, string> flag)
    {
        var text = Encoding.Latin1.GetString(data);
        bool Has(string k) => text.Contains(k, StringComparison.Ordinal) || text.Contains(HexEscape(k), StringComparison.Ordinal);
        if (Has("/JavaScript") || Has("/JS")) flag(25, "PDF JavaScript", "PDF JavaScript içeriyor.");
        if (Has("/OpenAction") || Has("/AA")) flag(10, "PDF otomatik eylem", "PDF açılışta otomatik eylem (/OpenAction veya /AA) tanımlıyor.");
        if (Has("/Launch")) flag(35, "PDF /Launch", "PDF harici program başlatma (/Launch) eylemi içeriyor.");
        if (Has("/EmbeddedFile")) flag(15, "PDF gömülü dosya", "PDF içinde gömülü dosya var.");
        if (Has("/SubmitForm") || Has("/URI")) flag(0, "PDF link/form", "PDF link veya form gönderimi içeriyor (bilgi).");
        if (Has("/XFA")) flag(5, "PDF XFA", "PDF XFA formu içeriyor.");
    }

    /// <summary>PDF ad gizleme: /JavaScript → /J#61vaScript gibi biçimler için basit bir varyant.</summary>
    private static string HexEscape(string key) => key.Length > 2 ? key[..2] + "#" + ((int)key[2]).ToString("x2") + key[3..] : key;

    public sealed record ZipEntry(string Name, bool Encrypted, long Size);

    /// <summary>ZIP merkez dizinini okur (dosya açmadan); şifreli girdiler bayrak bitinden anlaşılır.</summary>
    public static List<ZipEntry> ReadZipDirectory(byte[] data, int max = 5000)
    {
        var entries = new List<ZipEntry>();
        var eocd = -1;
        for (var i = data.Length - 22; i >= Math.Max(0, data.Length - 65557); i--)
            if (data[i] == 0x50 && data[i + 1] == 0x4B && data[i + 2] == 0x05 && data[i + 3] == 0x06) { eocd = i; break; }
        if (eocd < 0) return entries;
        var count = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(eocd + 10));
        var offset = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(eocd + 16));
        var p = offset;
        for (var n = 0; n < count && n < max && p >= 0 && p + 46 <= data.Length; n++)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(p)) != 0x02014B50) break;
            var flags = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(p + 8));
            var usize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(p + 24));
            var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(p + 28));
            var extraLen = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(p + 30));
            var commentLen = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(p + 32));
            if (p + 46 + nameLen > data.Length) break;
            var enc = (flags & 0x0800) != 0 ? Encoding.UTF8 : Encoding.Latin1;
            entries.Add(new ZipEntry(enc.GetString(data, p + 46, nameLen), (flags & 1) != 0, usize));
            p += 46 + nameLen + extraLen + commentLen;
        }
        return entries;
    }

    private static void AnalyzeZip(byte[] data, AttachmentInfo info, Action<int, string, string> flag)
    {
        var entries = ReadZipDirectory(data);
        var isOoxml = entries.Any(e => e.Name == "[Content_Types].xml");
        if (isOoxml)
        {
            if (entries.Any(e => e.Name.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase)))
                flag(30, "VBA makrosu", "Office belgesinde vbaProject.bin (VBA makro) var.");
            if (entries.Any(e => e.Name.Contains("/embeddings/", StringComparison.OrdinalIgnoreCase) && e.Name.EndsWith(".bin", StringComparison.OrdinalIgnoreCase)))
                flag(12, "gömülü OLE nesnesi", "Office belgesinde gömülü OLE nesnesi var.");
            if (entries.Any(e => e.Name.EndsWith(".rels", StringComparison.OrdinalIgnoreCase)) && HasExternalTemplate(data))
                flag(25, "uzak şablon", "Office belgesi harici (uzak) şablon/ilişki referansı içeriyor (template injection).");
            return;
        }
        if (entries.Count == 0)
        {
            flag(5, "okunamayan arşiv", "ZIP dizini okunamadı (bozuk veya alışılmadık biçim).");
            return;
        }
        foreach (var e in entries.Take(200)) info.InnerFiles.Add(e.Name + (e.Encrypted ? "  [şifreli]" : ""));
        if (entries.Any(e => e.Encrypted))
            flag(20, "şifreli arşiv", "parola korumalı ZIP; içerik antivirüs taramasından kaçabilir.");
        foreach (var e in entries)
        {
            var ext = Path.GetExtension(e.Name).ToLowerInvariant();
            if (RiskyExtensions.Contains(ext) || HtmlExtensions.Contains(ext))
                flag(30, "arşivde riskli dosya", $"arşiv içinde riskli dosya: {e.Name}");
            else if (MacroExtensions.Contains(ext))
                flag(18, "arşivde makrolu belge", $"arşiv içinde makro destekli belge: {e.Name}");
            else if (ArchiveExtensions.Contains(ext))
                flag(8, "iç içe arşiv", $"arşiv içinde başka bir arşiv: {e.Name}");
        }
    }

    private static bool HasExternalTemplate(byte[] data)
    {
        try
        {
            using var zip = new ZipArchive(new MemoryStream(data, false), ZipArchiveMode.Read);
            foreach (var e in zip.Entries.Where(e => e.FullName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase) && e.Length < 1_000_000))
            {
                using var r = new StreamReader(e.Open());
                var s = r.ReadToEnd();
                if (s.Contains("TargetMode=\"External\"", StringComparison.OrdinalIgnoreCase) &&
                    (s.Contains("attachedTemplate", StringComparison.OrdinalIgnoreCase) || s.Contains("oleObject", StringComparison.OrdinalIgnoreCase) || s.Contains("frame", StringComparison.OrdinalIgnoreCase)))
                    return true;
            }
        }
        catch (Exception) { }
        return false;
    }

    private static int IndexOf(byte[] hay, byte[] needle)
    {
        return hay.AsSpan().IndexOf(needle);
    }
}
