using System.Collections.ObjectModel;
using System.Net.Http;
using System.Windows;
using Crypton.App.Mvvm;
using Crypton.App.Services;
using Crypton.Mail.Analysis;
using Crypton.Mail.Export;
using Crypton.Mail.Model;
using Crypton.Mail.Parsing;
using Crypton.Mail.Reputation;
using Crypton.Mail.Storage;
using Microsoft.Win32;

namespace Crypton.App.ViewModels;

public sealed class AnalysisViewModel : ObservableObject
{
    private string _repStatus = "";
    public AnalysisResult Result { get; }
    public AnalysisViewModel(AnalysisResult result) => Result = result;

    public string Title => Result.Depth > 0 ? "↳ " + Result.SourceName : Result.SourceName;
    public string Subject => string.IsNullOrWhiteSpace(Result.Mail.Subject) ? "(konu yok)" : Result.Mail.Subject!;
    public string VerdictText => Result.VerdictText;
    public string VerdictKey => Result.Verdict.ToString();
    public string Time => Result.AnalyzedAt.ToString("HH:mm");
    public string FromText => (Result.Mail.FromName != null ? Result.Mail.FromName + " " : "") + "<" + (Result.Mail.FromAddress ?? "—") + ">";
    public string DateText => Result.Mail.Date?.ToString("yyyy-MM-dd HH:mm:ss zzz") ?? "—";
    public string ToText => Result.Mail.To.Count == 0 ? "—" : string.Join(", ", Result.Mail.To);
    public string FormatText => Result.Mail.Format.ToUpperInvariant() + (Result.Depth > 0 ? $" · ekli ileti (derinlik {Result.Depth})" : "");
    public string Counts => $"{Result.Findings.Count(f => f.Score > 0)} gösterge · {Result.Links.Count} link · {Result.Attachments.Count} ek · {Result.Nested.Count} ekli ileti";

    public IEnumerable<Finding> SenderFindings => Result.Findings.Where(f => f.Area is Area.Gonderici or Area.Kimlik);
    public IEnumerable<Finding> ReceivedFindings => Result.Findings.Where(f => f.Area == Area.Received);
    public IEnumerable<KeyValuePair<string, string>> SenderFields => new Dictionary<string, string>
    {
        ["From (adres)"] = Result.Mail.FromAddress ?? "—",
        ["Görünen ad"] = Result.Mail.FromName ?? "—",
        ["Reply-To"] = Result.Mail.ReplyTo ?? "—",
        ["Return-Path (zarf)"] = Result.Mail.ReturnPath ?? "—",
        ["Sender"] = Result.Mail.Sender ?? "—",
        ["Alıcılar"] = ToText,
        ["Message-ID"] = Result.Mail.MessageId ?? "—",
    };

    public string BodyText
    {
        get
        {
            var t = Result.Mail.TextBody;
            if (string.IsNullOrWhiteSpace(t) && !string.IsNullOrWhiteSpace(Result.Mail.HtmlBody)) t = LinkAnalyzer.HtmlToText(Result.Mail.HtmlBody!);
            t ??= "(gövde yok)";
            return t.Length > 200_000 ? t[..200_000] + "\n… (kısaltıldı)" : t;
        }
    }

    public ObservableCollection<ReputationResult> Reputation { get; } = new();
    public string RepStatus { get => _repStatus; set => Set(ref _repStatus, value); }
    public int RepBadCount => Reputation.Count(r => r.Status is Crypton.Mail.Reputation.RepStatus.Kotu or Crypton.Mail.Reputation.RepStatus.Supheli);
    public void RaiseReputation() => Raise(nameof(RepBadCount));
}

public sealed class MainViewModel : ObservableObject
{
    private readonly SettingsStore _store;
    private AnalysisViewModel? _selected;
    private AttachmentInfo? _selectedAttachment;
    private bool _busy;
    private string _status = "Bir .eml veya .msg dosyasını sürükleyip bırakın.";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    public MainViewModel(SettingsStore store)
    {
        _store = store;
        OpenCommand = new AsyncCommand(OpenDialogAsync, () => !Busy);
        SettingsCommand = new RelayCommand(OpenSettings);
        ReputationCommand = new AsyncCommand(LookupAsync, () => Selected != null && !Busy && ReputationAvailable);
        CopyDefangedCommand = new RelayCommand(() => Copy(ReportExporter.IocText(Selected!.Result.Iocs, true)), () => Selected != null);
        CopyRawCommand = new RelayCommand(() => Copy(ReportExporter.IocText(Selected!.Result.Iocs, false)), () => Selected != null);
        ExportCsvCommand = new RelayCommand(() => SaveText(ReportExporter.Csv(Selected!.Result.Iocs), "CSV dosyası|*.csv", "ioc.csv"), () => Selected != null);
        ExportMdCommand = new RelayCommand(() => SaveText(ReportExporter.Markdown(Selected!.Result), "Markdown|*.md", "rapor.md"), () => Selected != null);
        CopyReportCommand = new RelayCommand(() => Copy(ReportExporter.Markdown(Selected!.Result)), () => Selected != null);
        SaveAttachmentCommand = new RelayCommand(SaveAttachment, () => SelectedAttachment?.Data != null);
        OpenNestedCommand = new RelayCommand(p => { if (p is AnalysisResult r) ShowNested(r); });
        ClearCommand = new RelayCommand(() => { Recent.Clear(); Selected = null; }, () => Recent.Count > 0);
    }

    public ObservableCollection<AnalysisViewModel> Recent { get; } = new();
    public AnalysisViewModel? Selected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) { Raise(nameof(HasSelection)); SelectedAttachment = null; } }
    }
    public bool HasSelection => _selected != null;
    public AttachmentInfo? SelectedAttachment { get => _selectedAttachment; set => Set(ref _selectedAttachment, value); }
    public bool Busy { get => _busy; private set => Set(ref _busy, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public bool OnlineEnabled => _store.Settings.OnlineEnabled;
    private bool HasAnyKey => new[] { SettingsViewModel.KeyAbuseCh, SettingsViewModel.KeyVirusTotal, SettingsViewModel.KeyAbuseIpDb }
        .Any(k => !string.IsNullOrWhiteSpace(_store.GetKey(k)));
    public bool ReputationAvailable => OnlineEnabled && HasAnyKey;
    public string ReputationTooltip => !OnlineEnabled
        ? "Çevrimiçi sorgular kapalı. Ayarlar'dan \"Çevrimiçi itibar sorgularına izin ver\" seçeneğini açın."
        : !HasAnyKey ? "API anahtarı yok. Ayarlar'dan en az bir sağlayıcı (abuse.ch, VirusTotal, AbuseIPDB) için anahtar girin."
        : "Karma / URL / alan adı / IP göstergelerini itibar servislerinde sorgular. Göndermeden önce onay istenir; e-posta ve ekler gönderilmez.";
    private int _selectedTab;
    public int SelectedTab { get => _selectedTab; set => Set(ref _selectedTab, value); }
    public const int ReputationTabIndex = 7;
    public string CompanyDomainsText => _store.Settings.CompanyDomains.Count == 0 ? "Şirket alan adı tanımlı değil (Ayarlar)" : string.Join(", ", _store.Settings.CompanyDomains);

    public AsyncCommand OpenCommand { get; }
    public RelayCommand SettingsCommand { get; }
    public AsyncCommand ReputationCommand { get; }
    public RelayCommand CopyDefangedCommand { get; }
    public RelayCommand CopyRawCommand { get; }
    public RelayCommand ExportCsvCommand { get; }
    public RelayCommand ExportMdCommand { get; }
    public RelayCommand CopyReportCommand { get; }
    public RelayCommand SaveAttachmentCommand { get; }
    public RelayCommand OpenNestedCommand { get; }
    public RelayCommand ClearCommand { get; }

    private async Task OpenDialogAsync()
    {
        var dlg = new OpenFileDialog { Filter = "E-posta dosyaları (*.eml;*.msg)|*.eml;*.msg|Tüm dosyalar|*.*", Multiselect = true, Title = "E-posta dosyası aç" };
        if (dlg.ShowDialog() == true) await OpenFilesAsync(dlg.FileNames);
    }

    public async Task OpenFilesAsync(IEnumerable<string> paths)
    {
        var options = new AnalyzerOptions { CompanyDomains = _store.Settings.CompanyDomains.ToList() };
        Busy = true;
        try
        {
            foreach (var path in paths)
            {
                var name = Path.GetFileName(path);
                if (!MailLoader.IsSupported(path))
                {
                    Status = $"{name}: yalnızca .eml ve .msg desteklenir.";
                    continue;
                }
                Status = $"{name} analiz ediliyor…";
                try
                {
                    var result = await Task.Run(() => MailAnalyzer.AnalyzeFile(path, options));
                    var vm = new AnalysisViewModel(result);
                    Recent.Insert(0, vm);
                    Selected = vm;
                    Status = $"{name}: {result.VerdictText}.";
                }
                catch (MailLoadException ex)
                {
                    Status = $"{name}: {ex.Message}";
                    Dialogs.Info("Dosya açılamadı", $"{name}\n\n{ex.Message}", error: true);
                }
            }
        }
        finally { Busy = false; }
    }

    private void ShowNested(AnalysisResult r)
    {
        var existing = Recent.FirstOrDefault(x => ReferenceEquals(x.Result, r));
        if (existing == null)
        {
            existing = new AnalysisViewModel(r);
            var parentIndex = Selected != null ? Recent.IndexOf(Selected) : -1;
            Recent.Insert(parentIndex + 1, existing);
        }
        Selected = existing;
    }

    private async Task LookupAsync()
    {
        var sel = Selected!;
        if (!_store.Settings.OnlineEnabled)
        {
            Dialogs.Info("Çevrimiçi sorgu kapalı", "İtibar sorgusu varsayılan olarak kapalıdır. Ayarlar'dan \"Çevrimiçi itibar sorgularına izin ver\" seçeneğini açın ve en az bir API anahtarı girin.");
            return;
        }
        var service = ReputationService.Create(Http, new ReputationKeys
        {
            AbuseCh = _store.GetKey(SettingsViewModel.KeyAbuseCh),
            VirusTotal = _store.GetKey(SettingsViewModel.KeyVirusTotal),
            AbuseIpDb = _store.GetKey(SettingsViewModel.KeyAbuseIpDb),
        });
        if (service.Providers.Count == 0)
        {
            Dialogs.Info("API anahtarı yok", "Ayarlar'dan en az bir sağlayıcı için API anahtarı girin (abuse.ch, VirusTotal veya AbuseIPDB).");
            return;
        }
        var domains = _store.Settings.CompanyDomains;
        var eligible = ReputationService.Eligible(sel.Result.Iocs, domains).ToList();
        if (eligible.Count == 0) { sel.RepStatus = "Sorgulanacak IOC yok."; return; }
        var names = string.Join(", ", service.Providers.Select(p => p.Name));
        if (!Dialogs.Confirm("İtibar sorgula",
                $"{eligible.Count} gösterge (karma, URL, alan adı, IP) şu servislere gönderilecek: {names}.\n\nE-postanın kendisi ve ekler gönderilmez. Özel IP'ler ve şirket alan adları gönderilmez.\n\nDevam edilsin mi?", "Sorgula"))
            return;
        Busy = true;
        sel.Reputation.Clear();
        sel.RaiseReputation();
        SelectedTab = ReputationTabIndex;
        try
        {
            var progress = new Progress<string>(s => sel.RepStatus = "Sorgulanıyor: " + s);
            var results = await service.LookupAllAsync(sel.Result.Iocs, domains, progress, CancellationToken.None);
            foreach (var r in results.OrderBy(r => r.Status)) sel.Reputation.Add(r);
            var bad = results.Count(r => r.Status is RepStatus.Kotu or RepStatus.Supheli);
            var err = results.Count(r => r.Status is RepStatus.Hata or RepStatus.Limit);
            sel.RepStatus = $"{results.Count} sorgu tamamlandı: {bad} kötü/şüpheli, {err} hata/sınır." +
                            (results.Any(r => r.Status == RepStatus.Limit) ? " Hız sınırına ulaşıldı; kalan sorgular yapılmadı." : "") +
                            " \"Kayıt yok\", göstergenin temiz olduğu anlamına gelmez.";
        }
        finally
        {
            Busy = false;
            sel.RaiseReputation();
            if (Selected == sel) SelectedTab = ReputationTabIndex;
        }
    }

    private void OpenSettings()
    {
        var vm = new SettingsViewModel(_store);
        if (SettingsWindow.Show(vm))
        {
            Raise(nameof(OnlineEnabled));
            Raise(nameof(ReputationAvailable));
            Raise(nameof(ReputationTooltip));
            System.Windows.Input.CommandManager.InvalidateRequerySuggested();
            Raise(nameof(CompanyDomainsText));
            Status = "Ayarlar kaydedildi. Yeni şirket alan adları sonraki analizlerde kullanılır.";
        }
    }

    private void SaveAttachment()
    {
        var a = SelectedAttachment!;
        var risky = a.Flags.Count > 0;
        if (!Dialogs.Confirm("Eki kaydet",
                $"\"{a.FileName}\" diske yazılacak.\n\n{(risky ? "Bu ek için risk göstergeleri var: " + a.FlagsText + "\n\n" : "")}Kaydedilen dosyayı açmayın veya çalıştırmayın; yalnızca izole bir analiz ortamında inceleyin.",
                "Kaydet", danger: true, requireCheck: "Riskleri anlıyorum; dosyayı açmayacağım."))
            return;
        var safeName = string.Concat(a.FileName.Split(Path.GetInvalidFileNameChars())).Replace('\u202E', '_');
        var dlg = new SaveFileDialog { FileName = safeName + ".bin", Filter = "Tüm dosyalar|*.*", Title = "Eki kaydet (uzantıya .bin eklendi)" };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllBytes(dlg.FileName, a.Data!);
        Status = $"Ek kaydedildi: {dlg.FileName}";
    }

    private void Copy(string text)
    {
        try
        {
            Clipboard.SetText(text);
            Status = "Panoya kopyalandı.";
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            Status = "Pano şu anda kullanılamıyor; tekrar deneyin.";
        }
    }

    private void SaveText(string text, string filter, string defaultName)
    {
        var baseName = Path.GetFileNameWithoutExtension(Selected!.Result.SourceName);
        var dlg = new SaveFileDialog { Filter = filter, FileName = baseName + "-" + defaultName };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllText(dlg.FileName, text, new System.Text.UTF8Encoding(true));
        Status = $"Kaydedildi: {dlg.FileName}";
    }
}
