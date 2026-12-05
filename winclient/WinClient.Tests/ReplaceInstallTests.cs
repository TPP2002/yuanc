using WinClient.Core.Hosting;
using Xunit;

namespace WinClient.Tests;

public sealed class ReplaceInstallTests
{
    private const string Version = "0.1.14";
    private static readonly string New = Path.GetFullPath(Path.Combine("app", Version, "YuanC-Client.exe"));
    private static readonly string Old = Path.GetFullPath(Path.Combine("app", "0.1.11", "YuanC-Client.exe"));
    private sealed class Host : IReplaceInstallHost
    {
        public readonly List<string> Calls = [];
        public readonly List<string> Lines = [];
        public string? Previous;
        public string? Fail;
        public int FailStart;
        public int Starts;
        public bool Healthy = true;
        public bool Present = true;
        private void Call(string name) { Calls.Add(name); if (Fail == name) throw new InvalidOperationException(); }
        public string CopyProgram() { Call("copy"); return New; }
        public string? RegisteredExecutable() { Call("registered"); return Previous; }
        public bool Exists(string path) { Call("exists:" + path); return Present; }
        public Task RetireAsync(string executable) { Call("retire:" + executable); return Task.CompletedTask; }
        public int CloseInstalledUi() { Call("close"); return 1; }
        public Task RegisterAsync(string executable) { Call("register:" + executable); return Task.CompletedTask; }
        public Task StartAsync() { Call("start"); if (++Starts == FailStart) throw new InvalidOperationException(); return Task.CompletedTask; }
        public Task StopAsync() { Call("stop"); return Task.CompletedTask; }
        public Task<bool> WaitHealthyAsync(string version) { Call("healthy:" + version); return Task.FromResult(Healthy); }
        public IReadOnlyList<string> ApplyEntryPoints(string executable, string version) { Call("entries:" + executable + ":" + version); return []; }
        public (int Deleted, int Kept) CleanupOld(string keepExecutable) { Call("cleanup:" + keepExecutable); return (0, 0); }
        public void Log(string line) => Lines.Add(line);
    }
    private static Task<InstallOutcome> Run(Host host) => ReplaceInstall.RunAsync(host, Version);
    private static string Entry(string path, string version) => "entries:" + path + ":" + version;
    [Fact]
    public async Task FreshInstallRegistersStartsChecksThenEntriesAndCleanup()
    {
        var h = new Host(); Assert.Equal(InstallOutcome.Ok, await Run(h));
        Assert.Equal(new[] { "copy", "registered", "register:" + New, "start", "healthy:" + Version, Entry(New, Version), "cleanup:" + New }, h.Calls);
    }
    [Fact]
    public async Task UpgradeRetiresOldClosesUiThenInstallsNew()
    {
        var h = new Host { Previous = Old }; Assert.Equal(InstallOutcome.Ok, await Run(h));
        Assert.Equal(new[] { "copy", "registered", "retire:" + New, "close", "register:" + New, "start", "healthy:" + Version, Entry(New, Version), "cleanup:" + New }, h.Calls);
    }
    [Fact]
    public async Task CopyFailureChangesNothing() { var h = new Host { Fail = "copy" }; Assert.Equal(InstallOutcome.CopyFailed, await Run(h)); Assert.Equal(new[] { "copy" }, h.Calls); }
    [Fact]
    public async Task RetireFailureInstallsNothing() { var h = new Host { Previous = Old, Fail = "retire:" + New }; Assert.Equal(InstallOutcome.RetireFailed, await Run(h)); Assert.Equal(new[] { "copy", "registered", "retire:" + New }, h.Calls); }
    [Fact]
    public async Task UnhealthyNewVersionRollsBackToPrevious()
    {
        var h = new Host { Previous = Old, Healthy = false }; Assert.Equal(InstallOutcome.RolledBack, await Run(h));
        Assert.Equal(new[] { "copy", "registered", "retire:" + New, "close", "register:" + New, "start", "healthy:" + Version, "exists:" + Old, "stop", "register:" + Old, "start", Entry(Old, "0.1.11") }, h.Calls);
    }
    [Fact]
    public async Task StartFailureRollsBackToPrevious()
    {
        var h = new Host { Previous = Old, FailStart = 1 };
        Assert.Equal(InstallOutcome.RolledBack, await Run(h));
        Assert.Equal(new[] { "copy", "registered", "retire:" + New, "close", "register:" + New, "start", "exists:" + Old, "stop", "register:" + Old, "start", Entry(Old, "0.1.11") }, h.Calls);
    }
    [Fact]
    public async Task MissingPreviousIsNotRolledBack() { var h = new Host { Previous = Old, Healthy = false, Present = false }; Assert.Equal(InstallOutcome.RollbackMissing, await Run(h)); Assert.DoesNotContain("stop", h.Calls); Assert.DoesNotContain("register:" + Old, h.Calls); Assert.DoesNotContain("cleanup:" + New, h.Calls); }
    [Fact]
    public async Task FailedRollbackIsReported() { var h = new Host { Previous = Old, Healthy = false, FailStart = 2 }; Assert.Equal(InstallOutcome.RollbackFailed, await Run(h)); Assert.DoesNotContain(h.Calls, x => x.StartsWith("entries:") || x.StartsWith("cleanup:")); }
    [Fact]
    public async Task FreshInstallFailureDoesNotRollBack() { var h = new Host { Healthy = false }; Assert.Equal(InstallOutcome.ServiceFailed, await Run(h)); Assert.DoesNotContain(h.Calls, x => x == "stop" || x.StartsWith("entries:") || x.StartsWith("cleanup:")); }
    [Fact]
    public async Task SameExecutableIsNotRetired() { var h = new Host { Previous = New.ToUpperInvariant() }; Assert.Equal(InstallOutcome.Ok, await Run(h)); Assert.DoesNotContain(h.Calls, x => x == "close" || x.StartsWith("retire:")); }
    [Fact]
    public async Task EveryRunWritesInstallLog() { var h = new Host(); await Run(h); Assert.StartsWith("安装开始", h.Lines[0]); Assert.Equal("安装完成。", h.Lines[^1]); var bad = new Host { Previous = Old, Fail = "retire:" + New }; await Run(bad); Assert.Contains(bad.Lines, x => x.StartsWith("卸载旧版失败")); }
    [Fact]
    public void OutcomeTextsAreTheAgreedTexts()
    {
        var texts = new[] { "操作未完成，请重试或联系管理员。", "数据目录权限没能设好，没有安装。请重启电脑后再试，或联系管理员。", "新版程序没能复制到安装目录，电脑上的版本没有变。可能被安全软件拦下了，请允许后再试，或联系管理员。", "旧版没能卸载，新版没有安装。请重启电脑后再点一次「安装这个版本」，还不行就联系管理员。", "后台服务没能启动。请重启电脑后再试，或联系管理员。", "新版本的后台服务未能启动，已改回原来的版本，可以照常连接。请联系管理员。", "新版本的后台服务未能启动，原来的版本已经不在，没有改回。请重新安装，或联系管理员。", "新版本的后台服务未能启动，改回原来的版本也没成功。请重启电脑，或联系管理员。" };
        var codes = new[] { 1, 20, 21, 22, 23, 24, 25, 26 }; for (var i = 0; i < codes.Length; i++) Assert.Equal(texts[i], InstallOutcomeText.For(codes[i]));
        Assert.Equal("", InstallOutcomeText.For(0)); Assert.Equal(texts[0], InstallOutcomeText.For(99)); Assert.Equal(texts[0], InstallOutcomeText.For(-1));
    }
    [Fact]
    public void OutcomeCodesAreFixed() { Assert.Equal(new[] { 0, 1, 20, 21, 22, 23, 24, 25, 26 }, new[] { (int)InstallOutcome.Ok, (int)InstallOutcome.Failed, (int)InstallOutcome.DataDirectoryFailed, (int)InstallOutcome.CopyFailed, (int)InstallOutcome.RetireFailed, (int)InstallOutcome.ServiceFailed, (int)InstallOutcome.RolledBack, (int)InstallOutcome.RollbackMissing, (int)InstallOutcome.RollbackFailed }); }
}
