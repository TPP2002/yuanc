using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using WinClient.Core.Auth;
using WinClient.Core.Client;
using WinClient.Core.Firewall;
using WinClient.Core.Network;
using WinClient.Core.Pairing;
using WinClient.Core.State;
using Xunit;

namespace WinClient.Tests;

/// <summary>隧道网卡不在线或隧道路由缺失时重启连接内核的控制器用例;替身只记录调用,不碰真系统。</summary>
public sealed class TunnelSelfHealTests
{
    private static readonly TimeSpan PatrolWait = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan BackoffWait = TimeSpan.FromSeconds(2);

    private sealed class TestFirewall(List<string> order) : IKillSwitch
    {
        public bool HasPendingState { get; set; }
        public string? PendingMode { get; set; }
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, AuthEndpoint? auth = null)
        { order.Add("apply"); return Task.CompletedTask; }
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, int realityPort, AuthEndpoint? auth = null)
            => ApplyAsync(ips, program, hy2Port, auth);
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port)
        { order.Add("update"); return Task.CompletedTask; }
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, int realityPort)
        { order.Add("update"); return Task.CompletedTask; }
        public Task RemoveAsync() { order.Add("remove"); return Task.CompletedTask; }
        public Task<string?> RecoverAsync() { order.Add("recover"); return Task.FromResult<string?>(null); }
    }

    private sealed class TestTunnel(List<string> order) : ITunnelTransport
    {
        public JsonElement Config { get; private set; }
        public event EventHandler? TunnelDown;
        public void Drop() => TunnelDown?.Invoke(this, EventArgs.Empty);
        public Task StartAsync(JsonElement configuration, CancellationToken token)
        { Config = configuration; order.Add("start"); return Task.CompletedTask; }
        public void Stop() => order.Add("stop");
        public void Dispose() { }
    }

    /// <summary>按顺序回放探测结果,用完后一直回放最后一个。</summary>
    private sealed class ScriptedProbe(params bool?[] results) : ITunnelHealthProbe
    {
        private int index;
        public int Calls;
        public bool? IsIntact()
        {
            Interlocked.Increment(ref Calls);
            return results[Math.Min(Interlocked.Increment(ref index) - 1, results.Length - 1)];
        }
    }

    private sealed class TestTimers
    {
        private readonly List<(TimeSpan Delay, TaskCompletionSource Completion, string Purpose)> entries = [];
        private readonly Dictionary<string, System.Threading.Channels.Channel<(TimeSpan, TaskCompletionSource)>> queues = new();
        public int Published;
        public Task Delay(TimeSpan delay, CancellationToken token) => Delay(delay, token, "");
        public Task Delay(TimeSpan delay, CancellationToken token, string purpose)
        {
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            token.Register(() => completion.TrySetCanceled(token));
            lock (entries)
            {
                entries.Add((delay, completion, purpose));
                QueueFor(purpose).Writer.TryWrite((delay, completion));
            }
            return completion.Task;
        }
        private System.Threading.Channels.Channel<(TimeSpan, TaskCompletionSource)> QueueFor(string purpose)
        {
            if (!queues.TryGetValue(purpose, out var queue))
                queues[purpose] = queue = System.Threading.Channels.Channel.CreateUnbounded<(TimeSpan, TaskCompletionSource)>();
            return queue;
        }
        public ValueTask<(TimeSpan Delay, TaskCompletionSource Completion)> TakeAsync(string purpose, CancellationToken token)
        { lock (entries) return QueueFor(purpose).Reader.ReadAsync(token); }
        public TimeSpan[] For(params string[] purposes)
        { lock (entries) return entries.Where(e => purposes.Contains(e.Purpose)).Select(e => e.Delay).ToArray(); }
        public void Fire(string purpose, Func<TimeSpan, bool> match)
        {
            TaskCompletionSource target;
            lock (entries)
                target = entries.First(e => !e.Completion.Task.IsCompleted && e.Purpose == purpose && match(e.Delay)).Completion;
            target.SetResult();
        }
    }

    /// <summary>连上之后再挂订阅;连接初期的快照保护还没套上,不算自愈期间。</summary>
    private sealed class Sink
    {
        public Action<ClientSnapshot>? Target;
    }

    private static ClientController NewController(List<string> order, TestTimers timers, TestTunnel tunnel,
        ITunnelHealthProbe? probe, ConcurrentQueue<string>? journal = null, Sink? sink = null)
    {
        var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()), new TestFirewall(order), tunnel,
            Path.GetFullPath("fake.exe"), TestData.Device, timers.Delay, tunnelHealth: probe)
        { DelayWithPurposeAsync = timers.Delay, Journal = journal is null ? null : journal.Enqueue };
        controller.Changed += snapshot =>
        {
            Interlocked.Increment(ref timers.Published);
            sink?.Target?.Invoke(snapshot);
        };
        return controller;
    }

    private static async Task Until(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException("等待控制器处理超时。");
            await Task.Delay(10);
        }
    }

    /// <summary>放行一次 60 秒的巡检,用连接的串行锁当屏障等整轮做完。</summary>
    private static async Task FirePatrolAsync(ClientController controller, TestTimers timers)
    {
        var published = Volatile.Read(ref timers.Published);
        timers.Fire("巡检", d => d == PatrolWait);
        await Until(() => Volatile.Read(ref timers.Published) > published);
        await controller.ConnectAsync(); // 串行锁屏障:状态是已连接或重连中,直接返回,只等上一段做完。
    }

    private static async Task FireAsync(ClientController controller, TestTimers timers, string purpose, TimeSpan delay)
    {
        var published = Volatile.Read(ref timers.Published);
        timers.Fire(purpose, d => d == delay);
        await Until(() => Volatile.Read(ref timers.Published) > published);
        await controller.ConnectAsync();
    }

    /// <summary>一轮自愈链:先放行一次巡检看到坏,再走 5 秒复查、退避、重连回已连接。</summary>
    private static async Task BreakAndRecoverAsync(ClientController controller, TestTimers timers)
    {
        var backoffs = timers.For("退避").Length;
        await FirePatrolAsync(controller, timers);
        Assert.Contains(ClientController.TunnelRecheckDelay, timers.For("隧道复查"));
        await FireAsync(controller, timers, "隧道复查", ClientController.TunnelRecheckDelay);
        await Until(() => timers.For("退避").Length > backoffs);
        await FireAsync(controller, timers, "退避", BackoffWait);
        await Until(() => controller.Snapshot.State == ConnectionState.Connected);
        await controller.ConnectAsync(); // 串行锁屏障:等状态迁移整段做完再读记录与调用次序。
    }

    [Fact]
    public async Task BrokenTwiceRestartsKernelAndKeepsProtection()
    {
        var order = new List<string>();
        var timers = new TestTimers();
        var journal = new ConcurrentQueue<string>();
        var probe = new ScriptedProbe(false);
        var protections = new ConcurrentQueue<bool>();
        var sink = new Sink();
        using var controller = NewController(order, timers, new TestTunnel(order), probe, journal, sink);
        await controller.ConnectAsync();
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        // 从这里开始记:连接初期的快照保护还没套上,不算自愈期间。
        sink.Target = snapshot => protections.Enqueue(snapshot.ProtectionActive);
        await BreakAndRecoverAsync(controller, timers);
        var firstStart = order.IndexOf("start");
        Assert.True(firstStart >= 0);
        Assert.Equal(new[] { "stop", "start" }, order.Skip(firstStart + 1).ToArray());
        Assert.DoesNotContain("remove", order);
        Assert.NotEmpty(protections);
        Assert.All(protections, active => Assert.True(active));
        Assert.Equal(1, journal.Count(line => line == ClientController.TunnelBrokenJournal));
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
    }

    [Fact]
    public async Task IntactOnRecheckDoesNothing()
    {
        var order = new List<string>();
        var timers = new TestTimers();
        var journal = new ConcurrentQueue<string>();
        var probe = new ScriptedProbe(false, true);
        var tunnel = new TestTunnel(order);
        using var controller = NewController(order, timers, tunnel, probe, journal);
        await controller.ConnectAsync();
        await FirePatrolAsync(controller, timers);
        Assert.Contains(ClientController.TunnelRecheckDelay, timers.For("隧道复查"));
        await FireAsync(controller, timers, "隧道复查", ClientController.TunnelRecheckDelay);
        Assert.DoesNotContain("stop", order);
        Assert.Empty(timers.For("退避"));
        Assert.DoesNotContain(ClientController.TunnelBrokenJournal, journal);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(null)]
    public async Task IntactOrUnknownSchedulesNoRecheck(bool? intact)
    {
        var order = new List<string>();
        var timers = new TestTimers();
        var probe = new ScriptedProbe(intact);
        using var controller = NewController(order, timers, new TestTunnel(order), probe);
        await controller.ConnectAsync();
        await FirePatrolAsync(controller, timers);
        await Until(() => timers.For("巡检").Length >= 2);
        Assert.Empty(timers.For("隧道复查"));
        Assert.Empty(timers.For("退避"));
        Assert.DoesNotContain("stop", order);
    }

    [Fact]
    public async Task NoProbeSchedulesNoRecheck()
    {
        var order = new List<string>();
        var timers = new TestTimers();
        using var controller = NewController(order, timers, new TestTunnel(order), probe: null);
        await controller.ConnectAsync();
        await FirePatrolAsync(controller, timers);
        await Until(() => timers.For("巡检").Length >= 2);
        Assert.Empty(timers.For("隧道复查"));
        Assert.DoesNotContain("stop", order);
    }

    [Fact]
    public async Task NotConnectedDoesNotProbe()
    {
        var order = new List<string>();
        var timers = new TestTimers();
        var probe = new ScriptedProbe(false);
        var tunnel = new TestTunnel(order);
        using var controller = NewController(order, timers, tunnel, probe);
        await controller.ConnectAsync();
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        tunnel.Drop();
        await Until(() => timers.For("").Length >= 1);
        timers.Fire("", d => d == TimeSpan.Zero);
        await Until(() => controller.Snapshot.State == ConnectionState.Reconnecting);
        await FirePatrolAsync(controller, timers);
        Assert.Equal(0, probe.Calls);
        Assert.Empty(timers.For("隧道复查"));
    }

    [Fact]
    public async Task RepeatedBreakRestartsAgain()
    {
        var order = new List<string>();
        var timers = new TestTimers();
        var probe = new ScriptedProbe(false);
        using var controller = NewController(order, timers, new TestTunnel(order), probe);
        await controller.ConnectAsync();
        await BreakAndRecoverAsync(controller, timers);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        await BreakAndRecoverAsync(controller, timers);
        Assert.Equal(2, order.Count(x => x == "stop"));
        Assert.Equal(3, order.Count(x => x == "start"));
        Assert.DoesNotContain("remove", order);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
    }

    [Fact]
    public void TunnelHealthNeedsEveryRouteOnTunnelInterface()
    {
        Assert.Equal(new[] { "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2" }, TunnelHealth.RequiredPrefixes);
        const uint tunnel = 7;
        var full = new[]
        {
            new TunnelRoute(tunnel, "0.0.0.0/2"), new TunnelRoute(tunnel, "64.0.0.0/2"),
            new TunnelRoute(tunnel, "128.0.0.0/2"), new TunnelRoute(tunnel, "192.0.0.0/2")
        };
        Assert.True(TunnelHealth.IsIntact(tunnel, full));
        foreach (var prefix in TunnelHealth.RequiredPrefixes)
            Assert.False(TunnelHealth.IsIntact(tunnel, full.Where(route => route.Prefix != prefix)));
        Assert.False(TunnelHealth.IsIntact(tunnel,
            full.Select(route => route.Prefix == "64.0.0.0/2" ? new TunnelRoute(9, route.Prefix) : route)));
        Assert.False(TunnelHealth.IsIntact(null, full));
        Assert.True(TunnelHealth.IsIntact(tunnel, full.Concat(
            new[] { new TunnelRoute(9, "0.0.0.0/2"), new TunnelRoute(tunnel, "10.0.0.0/8") })));
    }

    [Fact]
    public void SystemRouteReaderReturnsLoopbackNetwork()
    {
        if (!OperatingSystem.IsWindows()) return;
        var routes = SystemTunnelHealthProbe.ReadIpv4Routes();
        Assert.NotNull(routes);
        Assert.Contains(routes!, route =>
            route.Prefix == "127.0.0.0/8" && route.InterfaceIndex == (uint)NetworkInterface.LoopbackInterfaceIndex);
        // 本机没有隧道网卡时等于 false;有时不看值,只要求不抛异常。
        _ = new SystemTunnelHealthProbe().IsIntact();
    }
}
