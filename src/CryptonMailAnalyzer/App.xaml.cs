using System.Windows;
using Crypton.App.Mvvm;
using Crypton.App.Services;
using Crypton.App.ViewModels;
using Crypton.Mail.Storage;

namespace Crypton.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Hata ayrıntıları (yığın izi, e-posta içeriği) diske veya ağa yazılmaz; kullanıcıya yalnızca Türkçe özet gösterilir.
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", ErrorText.ToUserMessage(args.Exception), error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", ErrorText.ToUserMessage(ex), error: true);

        var store = new SettingsStore();
        ContextMenu.Sync(store.Settings.ContextMenuEnabled, Environment.ProcessPath);
        var vm = new MainViewModel(store);
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();
        var files = ContextMenu.FilesToOpen(e.Args);
        if (files.Length > 0) _ = vm.OpenFilesAsync(files);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        base.OnExit(e);
        // Arka planda süreç kalmasın (bekleyen ağ isteği, iş parçacığı vb.).
        Environment.Exit(e.ApplicationExitCode);
    }
}

public static class ErrorText
{
    public static string ToUserMessage(Exception ex) => ex switch
    {
        Crypton.Mail.Parsing.MailLoadException m => m.Message,
        UnauthorizedAccessException => "Dosyaya erişim izni yok.",
        IOException io => "Dosya okunamadı veya yazılamadı: " + io.Message,
        OperationCanceledException => "İşlem iptal edildi.",
        _ => "Beklenmeyen bir hata oluştu (" + ex.GetType().Name + ").",
    };
}
