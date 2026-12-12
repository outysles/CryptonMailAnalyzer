using System.Windows;
using System.Windows.Media;
using Crypton.App.ViewModels;

namespace Crypton.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DragEnter += OnDragOver;
        DragOver += OnDragOver;
        DragLeave += (_, _) => Highlight(false);
        Drop += OnDrop;
    }

    private static string[] Files(DragEventArgs e) =>
        e.Data.GetDataPresent(DataFormats.FileDrop) && e.Data.GetData(DataFormats.FileDrop) is string[] f ? f : Array.Empty<string>();

    private void OnDragOver(object sender, DragEventArgs e)
    {
        var ok = Files(e).Any(Crypton.Mail.Parsing.MailLoader.IsSupported);
        e.Effects = ok ? DragDropEffects.Copy : DragDropEffects.None;
        Highlight(ok);
        e.Handled = true;
    }

    private async void OnDrop(object sender, DragEventArgs e)
    {
        Highlight(false);
        var files = Files(e);
        if (files.Length > 0 && DataContext is MainViewModel vm) await vm.OpenFilesAsync(files);
    }

    private void Highlight(bool on)
    {
        DropZone.BorderBrush = (Brush)FindResource(on ? "Accent" : "BorderStrong");
        DropZone.Background = (Brush)FindResource(on ? "AccentSoft" : "Bg2");
    }
}
