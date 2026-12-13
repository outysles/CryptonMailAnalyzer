using Crypton.Mail.Storage;
using Microsoft.Win32;

namespace Crypton.Mail.Tests;

public class ContextMenuTests
{
    [Fact]
    public void KeyPath_UsesSystemFileAssociations()
    {
        Assert.Equal(@"Software\Classes\SystemFileAssociations\.eml\shell\CryptonMailAnalyzer", ContextMenu.KeyPath(".eml"));
        Assert.Equal(@"Software\Classes\SystemFileAssociations\.msg\shell\CryptonMailAnalyzer", ContextMenu.KeyPath(".msg"));
    }

    [Fact]
    public void CommandLine_QuotesExeAndArgument()
    {
        Assert.Equal("\"C:\\My Apps\\CryptonMailAnalyzer.exe\" \"%1\"", ContextMenu.CommandLine(@"C:\My Apps\CryptonMailAnalyzer.exe"));
    }

    [Fact]
    public void FilesToOpen_KeepsOnlyExistingFiles()
    {
        var tmp = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".eml");
        File.WriteAllText(tmp, "x");
        try
        {
            var files = ContextMenu.FilesToOpen(new[] { tmp, @"C:\yok\yok.eml", "", "--flag" });
            Assert.Equal(new[] { Path.GetFullPath(tmp) }, files);
        }
        finally { File.Delete(tmp); }
    }

    [Fact]
    public void RegisterAndUnregister_RealRegistry_WithUniqueVerb()
    {
        var verb = "CryptonTest_" + Guid.NewGuid().ToString("N");
        const string exe = @"C:\Test Dir\CryptonMailAnalyzer.exe";
        try
        {
            ContextMenu.Register(exe, verb);
            Assert.True(ContextMenu.IsRegistered(exe, verb));
            Assert.False(ContextMenu.IsRegistered(@"C:\Other\CryptonMailAnalyzer.exe", verb));
            using var key = Registry.CurrentUser.OpenSubKey(ContextMenu.KeyPath(".msg", verb));
            Assert.Equal(ContextMenu.DisplayText, key!.GetValue(null));
            ContextMenu.Unregister(verb);
            Assert.Null(Registry.CurrentUser.OpenSubKey(ContextMenu.KeyPath(".eml", verb)));
        }
        finally { ContextMenu.Unregister(verb); }
    }
}
