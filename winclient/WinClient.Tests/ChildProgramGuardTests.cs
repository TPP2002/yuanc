using WinClient.Core.Client;
using WinClient.Core.Process;
using System.ComponentModel;
using System.Threading.Channels;
using Xunit;

namespace WinClient.Tests;

public sealed class ChildProgramGuardTests
{
    [Fact]
    public void BeginFiltersRememberedProgramsAndConfigureClearsThem()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\App\main.exe";
        const string keep = @"C:\Other\keep.exe";
        var store = new LearnedProgramStore(temp.Path);
        store.Save([new(keep, root), new(@"C:\Other\missing.exe", root),
            new(@"C:\Other\wrong.exe", @"C:\App\old.exe"), new(root, root)]);
        using var guard = new ChildProgramGuard(new FakeSnapshot(), store, @"C:\Windows", [], fileExists: path => !path.EndsWith("missing.exe"));
        guard.Begin([AppScope.Exact(root)]);
        Assert.Equal(keep, Assert.Single(guard.Learned));
        Assert.Equal(keep, Assert.Single(store.Load()).Path);
        guard.Configure(RoutingPolicy.Create("global", [root]));
        Assert.Single(guard.Learned);
        guard.Configure(RoutingPolicy.Create("apps", [], true));
        Assert.Empty(guard.Learned);
        guard.Configure(RoutingPolicy.Create("global", [], false));
        Assert.Empty(store.Load());
    }
    [Fact]
    public void ConfigureDisabledClearsBothFilesAndUnchangedPolicyDoesNotWrite()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\App\main.exe";
        var store = new LearnedProgramStore(temp.Path);
        store.Save([new(@"C:\Other\keep.exe", root)]);
        using var guard = new ChildProgramGuard(new FakeSnapshot(), store, @"C:\Windows", [], fileExists: _ => true);
        guard.Begin([AppScope.Exact(root)]);
        File.SetLastWriteTimeUtc(store.RuleSetPath, DateTime.UnixEpoch);
        guard.Configure(RoutingPolicy.Create("global", [root], true));
        Assert.Equal(DateTime.UnixEpoch, File.GetLastWriteTimeUtc(store.RuleSetPath));
        guard.Configure(RoutingPolicy.Create("global", [root], false));
        Assert.Empty(guard.Learned);
        Assert.Empty(store.Load());
        Assert.Equal("{\"version\":3,\"rules\":[]}", File.ReadAllText(store.RuleSetPath));
    }
    private sealed class FakeSnapshot(params ProcessEntry[] entries) : IProcessSnapshot
    {
        public IReadOnlyList<ProcessEntry> Snapshot() => entries;
    }

    [Fact]
    public void FailedSaveKeepsPendingProgramForRetry()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\Apps\root.exe";
        const string child = @"C:\Tools\curl.exe";
        var store = new LearnedProgramStore(temp.Path);
        using var guard = new ChildProgramGuard(new FakeSnapshot(new(1, 0, 1, root), new(2, 1, 2, child)),
            store, @"C:\Windows", [], fileExists: _ => true);
        var messages = new List<string>(); guard.Journal = messages.Add;
        guard.Begin([AppScope.Exact(root)]);
        File.Delete(store.RuleSetPath);
        Directory.CreateDirectory(store.RuleSetPath);
        Assert.Empty(guard.ScanOnce());
        Assert.Empty(guard.Learned);
        Directory.Delete(store.RuleSetPath);
        Assert.Equal(child, Assert.Single(guard.ScanOnce()));
        Assert.Contains(messages, text => text is "自动带上程序没成功：IOException" or "自动带上程序没成功：UnauthorizedAccessException");
    }

    [Fact]
    public void ExtendFailureDoesNotEscape()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\Apps\root.exe";
        var store = new LearnedProgramStore(temp.Path);
        using var guard = new ChildProgramGuard(new FakeSnapshot(new(1, 0, 1, root), new(2, 1, 2, @"C:\Tools\curl.exe")),
            store, @"C:\Windows", [], fileExists: _ => true);
        var messages = new List<string>(); guard.Journal = messages.Add;
        guard.Extend = _ => throw new WinClient.Core.Firewall.WfpException("test", 1);
        guard.Begin([AppScope.Exact(root)]);
        guard.ScanOnce();
        Assert.Contains("自动带上程序没成功：WfpException 0x00000001", messages);
        Assert.Single(guard.Learned);
    }

    private sealed class CountingSnapshot(IReadOnlyList<ProcessEntry> entries) : IProcessSnapshot
    {
        public int Calls;
        public IReadOnlyList<ProcessEntry> Snapshot() { Interlocked.Increment(ref Calls); return entries; }
    }

    private sealed class DelayControl
    {
        public readonly Channel<(TimeSpan Delay, TaskCompletionSource Source)> Calls = Channel.CreateUnbounded<(TimeSpan, TaskCompletionSource)>();
        public Task Delay(TimeSpan delay, CancellationToken token)
        {
            var source = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Calls.Writer.TryWrite((delay, source));
            return source.Task.WaitAsync(token);
        }
        public async Task<(TimeSpan Delay, TaskCompletionSource Source)> Next() =>
            await Calls.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task StartStopAndResetUseOneLoopAndSpecifiedDelays()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\Apps\root.exe";
        const string child = @"C:\Tools\curl.exe";
        var snapshot = new CountingSnapshot([new(1, 0, 1, root), new(2, 1, 2, child)]);
        var delays = new DelayControl();
        using var guard = new ChildProgramGuard(snapshot, new LearnedProgramStore(temp.Path), @"C:\Windows", [], delays.Delay, fileExists: _ => true);
        var reset = new TaskCompletionSource<IReadOnlyList<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        guard.Reset = paths => reset.TrySetResult(paths);
        guard.Start();
        Assert.Equal(0, snapshot.Calls);
        guard.Begin([AppScope.Exact(root)]);
        guard.Start();
        var first = await delays.Next();
        Assert.Equal(ChildProgramGuard.ResetDelay, first.Delay);
        guard.Start();
        Assert.Equal(1, snapshot.Calls);
        Assert.False(reset.Task.IsCompleted);
        first.Source.SetResult();
        Assert.Equal(new[] { child }, await reset.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        var second = await delays.Next();
        Assert.Equal(ChildProgramGuard.PollInterval, second.Delay);
        guard.Stop(); guard.Stop();
        second.Source.TrySetResult();
        await Task.Delay(100);
        Assert.Equal(1, snapshot.Calls);
    }

    [Fact]
    public void FullLimitIsLoggedOnceAndWin32ErrorDoesNotRevealMessage()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\Apps\root.exe";
        var store = new LearnedProgramStore(temp.Path);
        store.Save(Enumerable.Range(0, 128).Select(i => new LearnedProgram($@"C:\Tools\{i}.exe", root)).ToArray());
        var snapshot = new CountingSnapshot([new(1, 0, 1, root), new(2, 1, 2, @"C:\Tools\new.exe")]);
        using var guard = new ChildProgramGuard(snapshot, store, @"C:\Windows", [], fileExists: _ => true);
        var lines = new List<string>(); guard.Journal = lines.Add;
        guard.Begin([AppScope.Exact(root)]);
        Assert.Empty(guard.ScanOnce());
        Assert.Empty(guard.ScanOnce());
        Assert.Equal(128, guard.Learned.Count);
        Assert.Equal("自动带上的程序已满 128 个，新的不再带上", Assert.Single(lines));
        using var other = new ChildProgramGuard(new FailingSnapshot(), new LearnedProgramStore(Path.Combine(temp.Path, "other")), @"C:\Windows", [], fileExists: _ => true);
        other.Journal = lines.Add; other.Begin([AppScope.Exact(root)]);
        other.ScanOnce(); other.ScanOnce();
        Assert.Single(lines, line => line == "自动带上程序没成功：Win32Exception 0x00000005");
    }

    private sealed class FailingSnapshot : IProcessSnapshot
    {
        public IReadOnlyList<ProcessEntry> Snapshot() => throw new Win32Exception(5, @"C:\private\secret.exe:1234");
    }

    [Fact]
    public void BeginAndScanSaveBeforeCallbacks()
    {
        using var temp = new TempDirectory();
        const string root = @"C:\Apps\root.exe";
        const string child = @"C:\Tools\curl.exe";
        var store = new LearnedProgramStore(temp.Path);
        using var guard = new ChildProgramGuard(new FakeSnapshot(new(1, 0, 1, root), new(2, 1, 2, child)),
            store, @"C:\Windows", [], fileExists: _ => true);
        var events = new List<string>();
        guard.Extend = paths => { Assert.Equal(child, Assert.Single(store.Load()).Path); events.Add("extend"); };
        guard.Journal = text => { Assert.Equal("自动带上：curl.exe", text); events.Add("journal"); };
        guard.Changed = () => events.Add("changed");
        guard.Begin([AppScope.Exact(root)]);
        Assert.Equal(child, Assert.Single(guard.ScanOnce()));
        Assert.Equal(new[] { "extend", "journal", "changed" }, events);
    }
}
