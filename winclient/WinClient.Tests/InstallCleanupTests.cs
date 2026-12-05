using WinClient.Core.Hosting;
using Xunit;

namespace WinClient.Tests;

public sealed class InstallCleanupTests
{
    private static readonly string Root = Path.GetFullPath("fictional-root");
    private static readonly string App = Path.Combine(Root, "app");
    private static readonly string Bin = Path.Combine(Root, "bin");
    private static string A(string version) => Path.Combine(App, version);
    private static string B(string version) => Path.Combine(Bin, version);
    private static string Keep => Path.Combine(A("0.1.14"), "YuanC-Client.exe");

    [Fact]
    public void SelectsOtherVersionDirectoriesOnly() => Assert.Equal(new[] { A("0.1.10"), A("0.1.11") }, InstallCleanup.Select(App, Keep, [A("0.1.10"), A("0.1.11"), A("0.1.14")], Bin, "", []));
    [Fact]
    public void SkipsNonVersionAndForeignDirectories() => Assert.Empty(InstallCleanup.Select(App, Keep, [A("backup"), Path.Combine(Root, "other", "0.1.11")], Bin, "", []));
    [Fact]
    public void SelectsNothingWhenKeepIsNotAVersionDirectory() => Assert.Empty(InstallCleanup.Select(App, Path.Combine(Root, "downloads", "client.exe"), [A("0.1.11")], Bin, "1.14.7", [B("1.13.21")]));
    [Fact]
    public void SelectsOldKernelDirectoriesOnly() => Assert.Equal(new[] { B("1.13.21") }, InstallCleanup.Select(App, Keep, [], Bin, "1.14.7", [B("1.13.21"), B("1.14.7"), B("tmp")]));
    [Fact]
    public void KeepsKernelDirectoriesWhenKernelVersionUnknown() => Assert.Empty(InstallCleanup.Select(App, Keep, [], Bin, "", [B("1.13.21")]));
}
