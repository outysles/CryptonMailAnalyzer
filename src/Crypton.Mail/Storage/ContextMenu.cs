using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Crypton.Mail.Storage;

/// <summary>Explorer sağ tık menüsü kaydı (HKCU, yönetici gerekmez). SystemFileAssociations kullanıldığı için
/// .eml/.msg için varsayılan posta uygulaması değişmez.</summary>
public static class ContextMenu
{
    public const string VerbName = "CryptonMailAnalyzer";
    public const string DisplayText = "Crypton Mail Analyzer ile analiz et";
    public static readonly string[] Extensions = { ".eml", ".msg" };

    public static string KeyPath(string extension, string verb = VerbName) =>
        $@"Software\Classes\SystemFileAssociations\{extension}\shell\{verb}";

    public static string CommandLine(string exePath) => $"\"{exePath}\" \"%1\"";

    /// <summary>Komut satırı argümanlarından açılacak dosyaları seçer.</summary>
    public static string[] FilesToOpen(IEnumerable<string> args) =>
        args.Where(a => !string.IsNullOrWhiteSpace(a) && File.Exists(a)).Select(Path.GetFullPath).ToArray();

    [SupportedOSPlatform("windows")]
    public static bool IsRegistered(string exePath, string verb = VerbName) =>
        Extensions.All(ext =>
        {
            using var cmd = Registry.CurrentUser.OpenSubKey(KeyPath(ext, verb) + @"\command");
            return string.Equals(cmd?.GetValue(null) as string, CommandLine(exePath), StringComparison.OrdinalIgnoreCase);
        });

    [SupportedOSPlatform("windows")]
    public static void Register(string exePath, string verb = VerbName)
    {
        foreach (var ext in Extensions)
        {
            using var key = Registry.CurrentUser.CreateSubKey(KeyPath(ext, verb));
            key.SetValue(null, DisplayText);
            key.SetValue("Icon", $"\"{exePath}\",0");
            using var cmd = key.CreateSubKey("command");
            cmd.SetValue(null, CommandLine(exePath));
        }
    }

    [SupportedOSPlatform("windows")]
    public static void Unregister(string verb = VerbName)
    {
        foreach (var ext in Extensions)
            Registry.CurrentUser.DeleteSubKeyTree(KeyPath(ext, verb), throwOnMissingSubKey: false);
    }

    /// <summary>Ayara göre kaydı uygular; exe taşındıysa yolu günceller. Hatalar sessizce yutulur.</summary>
    [SupportedOSPlatform("windows")]
    public static void Sync(bool enabled, string? exePath)
    {
        try
        {
            if (!enabled) Unregister();
            else if (!string.IsNullOrEmpty(exePath) && !IsRegistered(exePath)) Register(exePath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
    }
}
