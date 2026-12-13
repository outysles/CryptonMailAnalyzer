using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Crypton.Mail.Storage;

public sealed class AppSettings
{
    public List<string> CompanyDomains { get; set; } = new();
    public bool OnlineEnabled { get; set; }
    public bool ContextMenuEnabled { get; set; } = true;
    /// <summary>DPAPI (CurrentUser) ile şifrelenmiş anahtarlar, Base64.</summary>
    public Dictionary<string, string> ProtectedKeys { get; set; } = new();
}

/// <summary>Ayarlar %APPDATA%\CryptonMailAnalyzer\settings.json içinde tutulur (CRYPTON_MA_DATA_DIR ile değiştirilebilir).
/// API anahtarları Windows DPAPI (CurrentUser) ile şifrelenir: yalnızca aynı Windows kullanıcısı çözebilir.</summary>
[SupportedOSPlatform("windows")]
public sealed class SettingsStore
{
    public const string EnvVar = "CRYPTON_MA_DATA_DIR";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("CryptonMailAnalyzer.ApiKeys.v1");
    public string Root { get; }
    public string FilePath => Path.Combine(Root, "settings.json");
    public AppSettings Settings { get; private set; } = new();

    public SettingsStore(string? root = null)
    {
        var env = Environment.GetEnvironmentVariable(EnvVar);
        Root = root ?? (string.IsNullOrWhiteSpace(env)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CryptonMailAnalyzer")
            : env);
        Load();
    }

    public void Load()
    {
        try
        {
            Settings = File.Exists(FilePath) ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new() : new();
        }
        catch (JsonException)
        {
            Settings = new();
        }
    }

    public void Save()
    {
        Directory.CreateDirectory(Root);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(Settings, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, FilePath, overwrite: true);
    }

    public string? GetKey(string name)
    {
        if (!Settings.ProtectedKeys.TryGetValue(name, out var b64)) return null;
        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(b64), Entropy, DataProtectionScope.CurrentUser));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return null;
        }
    }

    public void SetKey(string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) { Settings.ProtectedKeys.Remove(name); return; }
        var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(value.Trim()), Entropy, DataProtectionScope.CurrentUser);
        Settings.ProtectedKeys[name] = Convert.ToBase64String(enc);
    }

    public static List<string> ParseDomains(string text) =>
        text.Split(new[] { ',', ';', '\n', '\r', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(d => d.Trim().TrimStart('@').ToLowerInvariant())
            .Where(d => d.Contains('.'))
            .Distinct().ToList();
}
