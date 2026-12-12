using System.Windows;
using System.Windows.Controls;
using Crypton.App.Mvvm;
using Crypton.Mail.Storage;

namespace Crypton.App.ViewModels;

public sealed class SettingsViewModel : ObservableObject
{
    public const string KeyAbuseCh = "abusech";
    public const string KeyVirusTotal = "virustotal";
    public const string KeyAbuseIpDb = "abuseipdb";
    private readonly SettingsStore _store;

    public SettingsViewModel(SettingsStore store)
    {
        _store = store;
        Domains = string.Join(Environment.NewLine, store.Settings.CompanyDomains);
        OnlineEnabled = store.Settings.OnlineEnabled;
        HasAbuseCh = store.GetKey(KeyAbuseCh) != null;
        HasVirusTotal = store.GetKey(KeyVirusTotal) != null;
        HasAbuseIpDb = store.GetKey(KeyAbuseIpDb) != null;
    }

    public string Domains { get; set; }
    public bool OnlineEnabled { get; set; }
    public bool HasAbuseCh { get; }
    public bool HasVirusTotal { get; }
    public bool HasAbuseIpDb { get; }
    public string DataDir => _store.Root;

    /// <summary>Boş bırakılan anahtar değişmez; "-" girilirse silinir.</summary>
    public void Save(string abuseCh, string vt, string abuseIpDb)
    {
        _store.Settings.CompanyDomains = SettingsStore.ParseDomains(Domains);
        _store.Settings.OnlineEnabled = OnlineEnabled;
        Apply(KeyAbuseCh, abuseCh);
        Apply(KeyVirusTotal, vt);
        Apply(KeyAbuseIpDb, abuseIpDb);
        _store.Save();
    }

    private void Apply(string name, string value)
    {
        if (value.Trim() == "-") _store.SetKey(name, null);
        else if (!string.IsNullOrWhiteSpace(value)) _store.SetKey(name, value);
    }
}

/// <summary>Ayarlar penceresi: tema ile uyumlu, kodla oluşturulur (kardeş uygulamalardaki Dialogs düzeni).</summary>
public static class SettingsWindow
{
    public static bool Show(SettingsViewModel vm)
    {
        var w = new Window
        {
            Title = "Ayarlar",
            Width = 560,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
            Owner = Application.Current.MainWindow,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        TextBlock Label(string s) => new() { Text = s, Style = (Style)Application.Current.FindResource("Label") };
        TextBlock Hint(string s) => new() { Text = s, Style = (Style)Application.Current.FindResource("Hint") };

        var root = new StackPanel { Margin = new Thickness(22) };
        root.Children.Add(new TextBlock { Text = "Ayarlar", Style = (Style)Application.Current.FindResource("H1") });
        root.Children.Add(Label("ŞİRKET ALAN ADLARI (her satıra bir tane)"));
        var domains = new TextBox { Text = vm.Domains, AcceptsReturn = true, Height = 80, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = (System.Windows.Media.FontFamily)Application.Current.FindResource("Mono") };
        root.Children.Add(domains);
        root.Children.Add(Hint("Benzer alan adı, görünen ad sahteciliği ve \"dışarıdan içeriyi taklit\" denetimleri bu listeyi kullanır."));

        var online = new CheckBox { Content = "Çevrimiçi itibar sorgularına izin ver (varsayılan: kapalı)", IsChecked = vm.OnlineEnabled, Margin = new Thickness(0, 14, 0, 2) };
        root.Children.Add(online);
        root.Children.Add(Hint("Açıkken bile sorgu yalnızca her analizde \"İtibar sorgula\" düğmesine basınca ve onayınızla yapılır. Yalnızca karma, URL, alan adı ve IP gönderilir; e-posta ve ekler asla gönderilmez."));

        PasswordBox Key(string title, bool has)
        {
            root.Children.Add(Label(title + (has ? "  ·  kayıtlı" : "  ·  tanımlı değil")));
            var pb = new PasswordBox();
            root.Children.Add(pb);
            return pb;
        }
        var abuse = Key("ABUSE.CH AUTH-KEY (URLhaus + MalwareBazaar)", vm.HasAbuseCh);
        var vt = Key("VIRUSTOTAL API ANAHTARI", vm.HasVirusTotal);
        var ipdb = Key("ABUSEIPDB API ANAHTARI", vm.HasAbuseIpDb);
        root.Children.Add(Hint("Boş bırakılan anahtar değişmez; silmek için \"-\" yazın. Anahtarlar Windows DPAPI (CurrentUser) ile şifrelenip saklanır."));
        root.Children.Add(Hint("Veri klasörü: " + vm.DataDir));

        var ok = new Button { Content = "Kaydet", MinWidth = 90, IsDefault = true, Style = (Style)Application.Current.FindResource("AccentButton") };
        var cancel = new Button { Content = "İptal", MinWidth = 90, IsCancel = true };
        ok.Click += (_, _) =>
        {
            vm.Domains = domains.Text;
            vm.OnlineEnabled = online.IsChecked == true;
            vm.Save(abuse.Password, vt.Password, ipdb.Password);
            w.DialogResult = true;
        };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        buttons.Children.Add(ok);
        buttons.Children.Add(cancel);
        root.Children.Add(buttons);
        w.Content = root;
        var result = w.ShowDialog() == true;
        abuse.Clear(); vt.Clear(); ipdb.Clear();
        return result;
    }
}
