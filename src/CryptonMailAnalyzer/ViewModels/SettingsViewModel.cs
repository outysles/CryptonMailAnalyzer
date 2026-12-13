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
        ContextMenuEnabled = store.Settings.ContextMenuEnabled;
    }

    public string Domains { get; set; }
    public bool OnlineEnabled { get; set; }
    public bool ContextMenuEnabled { get; set; }
    public string GetKey(string name) => _store.GetKey(name) ?? "";

    /// <summary>Boş bırakılan anahtar silinir.</summary>
    public void Save(string abuseCh, string vt, string abuseIpDb)
    {
        _store.Settings.CompanyDomains = SettingsStore.ParseDomains(Domains);
        _store.Settings.OnlineEnabled = OnlineEnabled;
        Apply(KeyAbuseCh, abuseCh);
        Apply(KeyVirusTotal, vt);
        Apply(KeyAbuseIpDb, abuseIpDb);
        _store.Settings.ContextMenuEnabled = ContextMenuEnabled;
        _store.Save();
        Crypton.Mail.Storage.ContextMenu.Sync(ContextMenuEnabled, Environment.ProcessPath);
    }

    private void Apply(string name, string value)
    {
        _store.SetKey(name, string.IsNullOrWhiteSpace(value) ? null : value.Trim());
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
        root.Children.Add(Label("ŞİRKET ALAN ADLARI (her satıra bir tane)"));
        var domains = new TextBox { Text = vm.Domains, AcceptsReturn = true, Height = 80, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = (System.Windows.Media.FontFamily)Application.Current.FindResource("Mono") };
        root.Children.Add(domains);
        root.Children.Add(Hint("Benzer alan adı, görünen ad sahteciliği ve \"dışarıdan içeriyi taklit\" denetimleri bu listeyi kullanır."));

        var online = new CheckBox { Content = "Çevrimiçi itibar sorgularına izin ver (varsayılan: kapalı)", IsChecked = vm.OnlineEnabled, Margin = new Thickness(0, 14, 0, 2) };
        root.Children.Add(online);
        var menu = new CheckBox { Content = "Sağ tık menüsüne ekle (.eml / .msg)", IsChecked = vm.ContextMenuEnabled, Margin = new Thickness(0, 10, 0, 2) };
        root.Children.Add(menu);
        root.Children.Add(Hint("Explorer'da dosyaya sağ tıklayıp \"Crypton Mail Analyzer ile analiz et\" seçilebilir. Varsayılan posta uygulaması değişmez."));

        PasswordBox Key(string title, string name)
        {
            root.Children.Add(Label(title));
            var pb = new PasswordBox { Password = vm.GetKey(name) };
            root.Children.Add(pb);
            return pb;
        }
        var abuse = Key("ABUSE.CH AUTH-KEY (URLhaus + MalwareBazaar)", SettingsViewModel.KeyAbuseCh);
        var vt = Key("VIRUSTOTAL API ANAHTARI", SettingsViewModel.KeyVirusTotal);
        var ipdb = Key("ABUSEIPDB API ANAHTARI", SettingsViewModel.KeyAbuseIpDb);

        var ok = new Button { Content = "Kaydet", MinWidth = 90, IsDefault = true, Style = (Style)Application.Current.FindResource("AccentButton") };
        var cancel = new Button { Content = "İptal", MinWidth = 90, IsCancel = true };
        ok.Click += (_, _) =>
        {
            vm.Domains = domains.Text;
            vm.OnlineEnabled = online.IsChecked == true;
            vm.ContextMenuEnabled = menu.IsChecked == true;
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
