using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using WinClient.Core.Client;
using WinClient.Core.Firewall;
using WinClient.Core.State;
using Xunit;

namespace WinClient.Tests;

/// <summary>Windows 防火墙服务没在运行、系统过滤层还在时照常连接:动防火墙的脚本都先查服务;执行器记下「只靠过滤层」,
/// 巡检只问服务、服务回来就报;撤销等服务恢复后补做还原;控制器如实提示。</summary>
public sealed class FirewallFilterOnlyTests
{
    private static readonly IPAddress[] Ips = [IPAddress.Parse("192.0.2.5")];
    private static string ProgramPath => Path.GetFullPath("sing-box.exe");
    private static readonly AuthEndpoint Auth = new(IPAddress.Parse("192.0.2.9"), 8443, Path.GetFullPath("service-old.exe"));
    private const string StopPending = "YUANC-FW-SERVICE=StopPending\r\n";
    private const string Stopped = "YUANC-FW-SERVICE=Stopped\r\n";
    private const string CleanPatrol = "{\"reenforced\":[],\"newly_disabled\":[],\"missing_rules\":[]}";

    private static IReadOnlyList<FirewallAction>[] FirewallPlans() =>
    [
        KillSwitchPlanner.Plan(Ips, KillSwitchPlanner.TunAlias, ProgramPath, 8443, KillSwitchMode.Apply),
        KillSwitchPlanner.PlanApps([ProgramPath]),
        KillSwitchPlanner.UpdateNode(Ips, ProgramPath, 8443),
        KillSwitchPlanner.RefreshAuth(Auth),
        KillSwitchPlanner.Plan([], "", "", 0, KillSwitchMode.Remove),
        [new RecoverFallback()],
        [new Patrol(KillSwitchPlanner.ExpectedRuleNames(true))],
        [new Patrol(KillSwitchPlanner.AppRuleNames(1), EnforceDefaultBlock: false)]
    ];

    private static string Script(IReadOnlyList<FirewallAction> actions, string directory) =>
        KillSwitchPlanner.ToPowerShellScript(actions, Path.Combine(directory, "killswitch-state.json"), Path.Combine(directory, "firewall-audit.json"));

    private static string StateJson(string mode) =>
        "{\"mode\":\"" + mode + "\",\"applied\":true,\"profiles\":[],\"rules\":["
        + "{\"Name\":\"YuanC-KS-Node-Tcp\",\"Program\":" + JsonSerializer.Serialize(ProgramPath) + ",\"RemoteAddress\":[\"192.0.2.5\"],\"Protocol\":\"TCP\",\"RemotePort\":\"443\"},"
        + "{\"Name\":\"YuanC-KS-Node-Udp\",\"Program\":" + JsonSerializer.Serialize(ProgramPath) + ",\"RemoteAddress\":[\"192.0.2.5\"],\"Protocol\":\"UDP\",\"RemotePort\":\"8443\"},"
        + "{\"Name\":\"YuanC-KS-Auth\",\"Program\":" + JsonSerializer.Serialize(Auth.Program) + ",\"RemoteAddress\":[\"192.0.2.9\"],\"Protocol\":\"TCP\",\"RemotePort\":\"8443\"}]}";

    private static JsonNode Marker(string directory) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(directory, "killswitch-filter-only.json")))!;

    private static string[] RuleNames(JsonNode marker) =>
        marker["rules"]!.AsArray().Select(rule => rule!["Name"]!.GetValue<string>()).ToArray();

    private static KillSwitchApplier Applier(string directory, Runner runner, Engine? engine, Func<Task>? delay = null) =>
        new(directory, runner, engine) { RestoreRetryDelay = delay ?? (() => new TaskCompletionSource().Task) };

    [Fact]
    public void EveryScriptThatTouchesFirewallChecksServiceOnce()
    {
        foreach (var actions in FirewallPlans())
        {
            var script = Script(actions, "run");
            var first = script.IndexOf(KillSwitchPlanner.ServiceCheck, StringComparison.Ordinal);
            Assert.True(first >= 0, "脚本里没有服务检查");
            Assert.Equal(first, script.LastIndexOf(KillSwitchPlanner.ServiceCheck, StringComparison.Ordinal));
        }
        Assert.DoesNotContain("YUANC-FW-SERVICE=", Script([new Audit()], "run"));
        Assert.StartsWith("$ErrorActionPreference = 'Stop'\n" + KillSwitchPlanner.ServiceCheck, KillSwitchApplier.ServiceStatusScript);
    }

    [Theory]
    [InlineData("StopPending")]
    [InlineData(null)]
    public void ScriptsExitFourBeforeAnyFirewallCall(string? service)
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var actions in FirewallPlans())
        {
            using var directory = new TempDirectory();
            var statePath = Path.Combine(directory.Path, "killswitch-state.json");
            File.WriteAllText(statePath, StateJson("global"));
            var script = Script(actions, directory.Path);
            var (exit, output, error) = RunScript(Stubs(script, service) + script);
            Assert.True(exit == KillSwitchApplier.ServiceStoppedExitCode, $"退出码应为 4，实际 {exit}：{output}{error}");
            Assert.Equal(service ?? "Missing", KillSwitchApplier.ReadServiceStatus(output));
            Assert.DoesNotContain("NET-CALLED:", output);
            Assert.Equal(StateJson("global"), File.ReadAllText(statePath));
        }
    }

    [Fact]
    public void ServiceStatusScriptReportsStatus()
    {
        if (!OperatingSystem.IsWindows()) return;
        var script = KillSwitchApplier.ServiceStatusScript;
        var (exit, output, error) = RunScript(Stubs(script, "Running") + script);
        Assert.True(exit == 0, "服务在运行时应以 0 退出：" + output + error);
        Assert.Equal("Running", KillSwitchApplier.ReadServiceStatus(output));
        (exit, output, error) = RunScript(Stubs(script, "StopPending") + script);
        Assert.True(exit == KillSwitchApplier.ServiceStoppedExitCode, "服务没在运行时应以 4 退出：" + output + error);
        Assert.Equal("StopPending", KillSwitchApplier.ReadServiceStatus(output));
    }

    [Fact]
    public void RemoveScriptGoesOnWhenServiceRunning()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var directory = new TempDirectory();
        var script = Script(KillSwitchPlanner.Plan([], "", "", 0, KillSwitchMode.Remove), directory.Path);
        var (_, output, _) = RunScript(Stubs(script, "Running") + script);
        Assert.Contains("NET-CALLED:Get-NetFirewallRule", output);
        Assert.Equal("", KillSwitchApplier.ReadServiceStatus(output));
    }

    [Fact]
    public async Task ApplyWithServiceStoppedKeepsFilterLayerAndRecordsIt()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var engine = new Engine();
        var applier = Applier(directory.Path, runner, engine);
        runner.Next(4, StopPending);
        await applier.ApplyAsync(Ips, ProgramPath, 8443, Auth);
        Assert.Equal(new[] { "install" }, engine.Calls);
        Assert.Equal("StopPending", applier.FilterOnlyStatus);
        Assert.True(applier.HasPendingState);
        Assert.Equal("global", applier.PendingMode);
        Assert.False(File.Exists(applier.StatePath));
        var marker = Marker(directory.Path);
        Assert.Equal("StopPending", marker["status"]!.GetValue<string>());
        Assert.Equal(new[] { "YuanC-KS-Node-Tcp", "YuanC-KS-Node-Udp", "YuanC-KS-Auth" }, RuleNames(marker));
        Assert.Equal("192.0.2.5", marker["rules"]![0]!["RemoteAddress"]![0]!.GetValue<string>());

        runner.Next(4, Stopped);
        await applier.ApplyBypassAsync(Ips, ProgramPath, 8443, 443);
        Assert.Equal("bypass", applier.PendingMode);
        Assert.Equal("Stopped", applier.FilterOnlyStatus);
        runner.Next(4, Stopped);
        await applier.ApplyAppsAsync([ProgramPath]);
        Assert.Equal("apps", applier.PendingMode);
        Assert.Empty(RuleNames(Marker(directory.Path)));
    }

    [Fact]
    public async Task ApplyWithoutFilterLayerStillRefuses()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        runner.Next(4, StopPending);
        var bare = Applier(directory.Path, runner, null);
        await Assert.ThrowsAsync<FirewallServiceStoppedException>(() => bare.ApplyAsync(Ips, ProgramPath, 8443));
        Assert.Null(bare.FilterOnlyStatus);
        Assert.False(bare.HasPendingState);

        File.WriteAllText(Path.Combine(directory.Path, "wfp-off"), "");
        runner.Next(4, StopPending);
        var off = Applier(directory.Path, runner, new Engine());
        await Assert.ThrowsAsync<FirewallServiceStoppedException>(() => off.ApplyAsync(Ips, ProgramPath, 8443));
        Assert.Null(off.FilterOnlyStatus);
    }

    [Fact]
    public async Task UpdateNodeOnFilterLayerSkipsScriptAndFullApplyClearsMarker()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var engine = new Engine();
        var applier = Applier(directory.Path, runner, engine);
        runner.Next(4, Stopped);
        await applier.ApplyAsync(Ips, ProgramPath, 8443, Auth);
        await applier.UpdateNodeAsync([IPAddress.Parse("192.0.2.6")], ProgramPath, 8443);
        Assert.Equal(1, runner.Count);
        Assert.Equal(new[] { "install", "install" }, engine.Calls);
        var marker = Marker(directory.Path);
        var tcp = marker["rules"]!.AsArray().Single(rule => rule!["Name"]!.GetValue<string>() == "YuanC-KS-Node-Tcp")!;
        Assert.Equal("192.0.2.6", tcp["RemoteAddress"]![0]!.GetValue<string>());
        Assert.Contains("YuanC-KS-Auth", RuleNames(marker));
        Assert.Equal("Stopped", applier.FilterOnlyStatus);
        Assert.Equal("global", applier.PendingMode);

        await applier.ApplyAsync(Ips, ProgramPath, 8443, Auth);
        Assert.Equal(2, runner.Count);
        Assert.Null(applier.FilterOnlyStatus);
        Assert.False(File.Exists(Path.Combine(directory.Path, "killswitch-filter-only.json")));
    }

    [Fact]
    public async Task PatrolWithoutRecordOnlyAsksServiceAndReportsItsReturn()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var applier = Applier(directory.Path, runner, new Engine());
        runner.Next(4, StopPending);
        await applier.ApplyAsync(Ips, ProgramPath, 8443);
        runner.Next(4, Stopped);
        var report = await applier.PatrolAsync(KillSwitchPlanner.ExpectedRuleNames(false));
        Assert.True(report.Clean);
        Assert.Equal(KillSwitchApplier.ServiceStatusScript, runner.Snapshot()[^1]);
        Assert.Equal("Stopped", applier.FilterOnlyStatus);
        runner.Next(0, "YUANC-FW-SERVICE=Running\r\n");
        report = await applier.PatrolAsync(KillSwitchPlanner.ExpectedRuleNames(false));
        Assert.Equal(new[] { KillSwitchApplier.ServiceBackMarker }, report.MissingRules);
        Assert.Equal(KillSwitchApplier.ServiceStatusScript, runner.Snapshot()[^1]);
        Assert.Equal("Stopped", applier.FilterOnlyStatus);
    }

    [Fact]
    public async Task PatrolWithRecordSwitchesToFilterLayerAndBack()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var applier = Applier(directory.Path, runner, new Engine());
        File.WriteAllText(applier.StatePath, StateJson("global"));
        runner.Next(4, StopPending);
        var report = await applier.PatrolAsync(KillSwitchPlanner.ExpectedRuleNames(true));
        Assert.True(report.Clean);
        Assert.Contains("Get-NetFirewallProfile", runner.Snapshot()[^1]);
        Assert.Equal("StopPending", applier.FilterOnlyStatus);
        Assert.Equal("global", applier.PendingMode);
        runner.Next(0, CleanPatrol);
        report = await applier.PatrolAsync(KillSwitchPlanner.ExpectedRuleNames(true));
        Assert.Equal(new[] { KillSwitchApplier.ServiceBackMarker }, report.MissingRules);
    }

    [Fact]
    public async Task PatrolWithoutFilterLayerNamesStoppedService()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var applier = Applier(directory.Path, runner, null);
        File.WriteAllText(applier.StatePath, StateJson("global"));
        runner.Next(4, Stopped);
        var stopped = await Assert.ThrowsAsync<FirewallServiceStoppedException>(() => applier.PatrolAsync(KillSwitchPlanner.ExpectedRuleNames(true)));
        Assert.Equal("Stopped", stopped.Status);
        Assert.Null(applier.FilterOnlyStatus);
    }

    [Fact]
    public async Task RemoveDefersRestoreAndRetriesUntilServiceIsBack()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var engine = new Engine();
        var ticks = new SemaphoreSlim(0);
        var applier = Applier(directory.Path, runner, engine, () => ticks.WaitAsync());
        File.WriteAllText(applier.StatePath, StateJson("global"));
        runner.Next(4, StopPending);
        await applier.RemoveAsync();
        Assert.Equal(KillSwitchApplier.RestoreDeferredWarning, applier.LastRemoveWarning);
        Assert.True(applier.RestoreDeferred);
        Assert.Equal(new[] { "remove" }, engine.Calls);
        Assert.Contains("remove deferred StopPending", File.ReadAllText(Path.Combine(directory.Path, "killswitch-recovery.log")));

        runner.Next(4, StopPending);
        ticks.Release();
        await Until(() => runner.Count == 2);
        await Task.Delay(50);
        Assert.True(applier.RestoreDeferred);
        runner.Next(0, "");
        ticks.Release();
        await Until(() => !applier.RestoreDeferred);
        var restore = Script(KillSwitchPlanner.Plan([], "", "", 0, KillSwitchMode.Remove), directory.Path);
        Assert.Equal(new[] { restore, restore, restore }, runner.Snapshot());
    }

    [Fact]
    public async Task RemoveWithoutRecordLeavesNothingToRestore()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var applier = Applier(directory.Path, runner, new Engine());
        runner.Next(4, StopPending);
        await applier.ApplyAsync(Ips, ProgramPath, 8443);
        runner.Next(4, StopPending);
        await applier.RemoveAsync();
        Assert.Null(applier.LastRemoveWarning);
        Assert.False(applier.RestoreDeferred);
        Assert.False(applier.HasPendingState);
        Assert.Null(applier.FilterOnlyStatus);
    }

    [Fact]
    public async Task NewApplyCancelsDeferredRestore()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var ticks = new SemaphoreSlim(0);
        var applier = Applier(directory.Path, runner, new Engine(), () => ticks.WaitAsync());
        File.WriteAllText(applier.StatePath, StateJson("global"));
        runner.Next(4, Stopped);
        await applier.RemoveAsync();
        Assert.True(applier.RestoreDeferred);
        await applier.ApplyAsync(Ips, ProgramPath, 8443);
        Assert.False(applier.RestoreDeferred);
        ticks.Release();
        await Task.Delay(200);
        Assert.Equal(2, runner.Count);
    }

    [Fact]
    public async Task RecoverDefersRestoreWithoutFallback()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var applier = Applier(directory.Path, runner, new Engine());
        File.WriteAllText(applier.StatePath, StateJson("global"));
        runner.Next(4, Stopped);
        Assert.Equal(KillSwitchApplier.RestoreDeferredWarning, await applier.RecoverAsync());
        Assert.Equal(1, runner.Count);
        Assert.True(applier.RestoreDeferred);
        Assert.True(applier.HasPendingState);
    }

    [Fact]
    public async Task RecoverWithoutRecordClearsFilterLayerMarker()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var engine = new Engine();
        var applier = Applier(directory.Path, runner, engine);
        runner.Next(4, Stopped);
        await applier.ApplyAsync(Ips, ProgramPath, 8443);
        Assert.Null(await applier.RecoverAsync());
        Assert.Equal(1, runner.Count);
        Assert.Equal(new[] { "install", "remove" }, engine.Calls);
        Assert.False(applier.HasPendingState);
    }

    [Fact]
    public async Task RefreshAuthUsesFilterLayerMarkerAfterRestart()
    {
        using var directory = new TempDirectory();
        var runner = new Runner();
        var engine = new Engine();
        runner.Next(4, Stopped);
        await Applier(directory.Path, runner, engine).ApplyAsync(Ips, ProgramPath, 8443, Auth);
        var restarted = Applier(directory.Path, runner, engine);
        Assert.False(await restarted.RefreshAuthAsync(Auth));
        var moved = Auth with { Program = Path.GetFullPath("service-new.exe") };
        Assert.True(await restarted.RefreshAuthAsync(moved));
        Assert.Equal(1, runner.Count);
        Assert.Equal(new[] { "install", "install" }, engine.Calls);
        Assert.Contains(engine.Policy, filter => filter.AppPath == moved.Program);
        var auth = Marker(directory.Path)["rules"]!.AsArray().Single(rule => rule!["Name"]!.GetValue<string>() == "YuanC-KS-Auth")!;
        Assert.Equal(moved.Program, auth["Program"]!.GetValue<string>());
        Assert.Equal(3, RuleNames(Marker(directory.Path)).Length);
        Assert.False(await restarted.RefreshAuthAsync(moved));
    }

    [Fact]
    public async Task RefreshAuthWithRecordFallsBackToFilterLayerWhenServiceStopped()
    {
        var moved = Auth with { Program = Path.GetFullPath("service-new.exe") };
        using var directory = new TempDirectory();
        var runner = new Runner();
        var applier = Applier(directory.Path, runner, new Engine());
        File.WriteAllText(applier.StatePath, StateJson("global"));
        runner.Next(4, Stopped);
        Assert.True(await applier.RefreshAuthAsync(moved));
        Assert.Equal("Stopped", applier.FilterOnlyStatus);
        Assert.Equal("global", applier.PendingMode);

        using var other = new TempDirectory();
        var bare = Applier(other.Path, runner, null);
        File.WriteAllText(bare.StatePath, StateJson("global"));
        runner.Next(4, Stopped);
        await Assert.ThrowsAsync<FirewallServiceStoppedException>(() => bare.RefreshAuthAsync(moved));
        Assert.Null(bare.FilterOnlyStatus);
    }

    [Fact]
    public async Task FirstConnectOnFilterLayerConnectsAndSaysSo()
    {
        var order = new List<string>();
        var journal = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var firewall = new FakeFirewall(order) { FilterOnlyStatus = "StopPending" };
        using var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()),
            firewall, new FakeTunnel(order), Path.GetFullPath("fake.exe"), TestData.Device, Never)
            { DelayWithPurposeAsync = (delay, token, _) => Never(delay, token), Journal = journal.Enqueue };
        await controller.ConnectAsync();
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        Assert.True(controller.Snapshot.ProtectionActive);
        Assert.Equal(new[] { "apply", "start" }, order);
        Assert.Equal("Windows 防火墙服务没在运行（状态：正在停止），断网保护暂由系统过滤层单独拦截，服务恢复后自动补上。", controller.Snapshot.Message);
        Assert.Equal("只靠系统过滤层拦截（Windows 防火墙服务：正在停止）", controller.Snapshot.GuardStatus);
        Assert.Contains("套用断网保护：防火墙服务没在运行，只靠系统过滤层", journal.ToArray());
    }

    [Fact]
    public async Task PatrolFollowsFilterLayerAndAnnouncesServiceBack()
    {
        var order = new List<string>();
        var timers = new Timers();
        var firewall = new FakeFirewall(order) { FilterOnlyStatus = "StopPending" };
        using var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()),
            firewall, new FakeTunnel(order), Path.GetFullPath("fake.exe"), TestData.Device, timers.Delay)
            { DelayWithPurposeAsync = timers.Delay };
        await controller.ConnectAsync();
        Assert.Equal(ClientController.FilterOnlyMessage("StopPending"), controller.Snapshot.Message);
        firewall.FilterOnlyStatus = "Stopped";
        await Patrol(timers);
        Assert.Equal(ClientController.FilterOnlyMessage("Stopped"), controller.Snapshot.Message);
        Assert.Equal("只靠系统过滤层拦截（Windows 防火墙服务：已停止）", controller.Snapshot.GuardStatus);

        firewall.FilterOnlyStatus = null;
        firewall.PatrolResults.Enqueue(PatrolReport.Empty with { MissingRules = [KillSwitchApplier.ServiceBackMarker] });
        await Patrol(timers);
        Assert.Equal(new[] { "apply", "start", "apply" }, order);
        Assert.Equal("Windows 防火墙服务已恢复，断网保护的两道拦截都已套上", controller.Snapshot.GuardStatus);
        Assert.Equal("断网保护已重新生效。", controller.Snapshot.Message);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
    }

    [Fact]
    public async Task PatrolWithBothGatesDownNamesStoppedService()
    {
        var order = new List<string>();
        var timers = new Timers();
        var firewall = new FakeFirewall(order);
        var stopped = new FirewallServiceStoppedException("Stopped");
        firewall.PatrolResults.Enqueue(stopped);
        using var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()),
            firewall, new FakeTunnel(order), Path.GetFullPath("fake.exe"), TestData.Device, timers.Delay)
            { DelayWithPurposeAsync = timers.Delay };
        await controller.ConnectAsync();
        await Patrol(timers);
        Assert.Equal(stopped.Message, controller.Snapshot.GuardStatus);
        Assert.Equal(stopped.Message, controller.Snapshot.Message);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
    }

    [Fact]
    public async Task DisconnectWithDeferredRestoreSaysSo()
    {
        var order = new List<string>();
        var journal = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var firewall = new FakeFirewall(order) { FilterOnlyStatus = "StopPending" };
        using var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()),
            firewall, new FakeTunnel(order), Path.GetFullPath("fake.exe"), TestData.Device, Never)
            { DelayWithPurposeAsync = (delay, token, _) => Never(delay, token), Journal = journal.Enqueue };
        await controller.ConnectAsync();
        firewall.LastRemoveWarning = KillSwitchApplier.RestoreDeferredWarning;
        await controller.DisconnectAsync();
        Assert.Equal(ConnectionState.Disconnected, controller.Snapshot.State);
        Assert.Equal("已断开。Windows 防火墙服务没在运行，系统防火墙里本软件改过的设置暂时还原不了，服务恢复后自动还原；上不了网就重启电脑。",
            controller.Snapshot.Message);
        Assert.Contains("撤销断网保护：防火墙服务没在运行，系统防火墙的设置等服务恢复后自动还原", journal.ToArray());
    }

    private static Task Never(TimeSpan delay, CancellationToken token) => Task.Delay(Timeout.InfiniteTimeSpan, token);

    private static async Task Until(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException("等待处理超时。");
            await Task.Delay(10);
        }
    }

    /// <summary>放行一次巡检,等下一次巡检排上(说明这一轮已经处理完、快照已发出)。</summary>
    private static async Task Patrol(Timers timers)
    {
        var scheduled = timers.Count("巡检");
        timers.Fire("巡检");
        await Until(() => timers.Count("巡检") > scheduled);
    }

    /// <summary>桩函数:服务状态取场景值(null 表示查不到这个服务);脚本里出现的每个 *-Net* 命令都换成只打一行就抛错的本地函数,碰不到真系统。</summary>
    private static string Stubs(string script, string? service)
    {
        var stubs = new StringBuilder(service is null
            ? "function Get-Service { throw '找不到服务' }\n"
            : "function Get-Service { [pscustomobject]@{ Status = '" + service + "' } }\n");
        foreach (var name in Regex.Matches(script, "[A-Za-z]+-Net[A-Za-z]+").Select(match => match.Value).Distinct(StringComparer.OrdinalIgnoreCase))
            stubs.Append("function " + name + " { [Console]::Out.WriteLine('NET-CALLED:" + name + "'); throw '桩函数' }\n");
        return stubs.ToString();
    }

    private static (int ExitCode, string Output, string Error) RunScript(string script)
    {
        using var process = new Process { StartInfo = KillSwitchApplier.CreateStartInfo(script) };
        if (!process.Start()) return (-1, "", "无法启动 PowerShell。");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(60000))
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit();
            return (-1, output.Result, error.Result + " 超时");
        }
        return (process.ExitCode, output.Result, error.Result);
    }

    /// <summary>过滤层替身:记下装与撤,列出的过滤器名取最近一次装上的。</summary>
    private sealed class Engine : IWfpEngine
    {
        private readonly List<string> calls = [];
        public IReadOnlyList<WfpFilterSpec> Policy { get; private set; } = [];
        public string[] Calls { get { lock (calls) return calls.ToArray(); } }
        public void Install(IReadOnlyList<WfpFilterSpec> filters) { lock (calls) calls.Add("install"); Policy = filters; }
        public void Remove() { lock (calls) calls.Add("remove"); Policy = []; }
        public IReadOnlyList<string> ListFilterNames() => Policy.Select(filter => filter.Name).ToArray();
    }

    /// <summary>脚本执行替身:按队列给结果(队列空了给退出码 0),记下每次跑的脚本。</summary>
    private sealed class Runner : ICommandRunner
    {
        private readonly Queue<CommandResult> results = new();
        private readonly List<string> scripts = [];
        public void Next(int exit, string output) { lock (scripts) results.Enqueue(new CommandResult(exit, output)); }
        public int Count { get { lock (scripts) return scripts.Count; } }
        public string[] Snapshot() { lock (scripts) return scripts.ToArray(); }
        public Task<CommandResult> RunAsync(ProcessStartInfo startInfo, CancellationToken cancellationToken = default)
        {
            lock (scripts)
            {
                scripts.Add(startInfo.ArgumentList.Last());
                return Task.FromResult(results.Count == 0 ? new CommandResult(0, "") : results.Dequeue());
            }
        }
    }

    /// <summary>定时器替身:按用途排队,由用例逐个放行。</summary>
    private sealed class Timers
    {
        private readonly List<(TaskCompletionSource Completion, string Purpose)> entries = [];
        public Task Delay(TimeSpan delay, CancellationToken token) => Delay(delay, token, "");
        public Task Delay(TimeSpan delay, CancellationToken token, string purpose)
        {
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            token.Register(() => completion.TrySetCanceled(token));
            lock (entries) entries.Add((completion, purpose));
            return completion.Task;
        }
        public int Count(string purpose) { lock (entries) return entries.Count(entry => entry.Purpose == purpose); }
        public void Fire(string purpose)
        {
            TaskCompletionSource target;
            lock (entries) target = entries.First(entry => !entry.Completion.Task.IsCompleted && entry.Purpose == purpose).Completion;
            target.SetResult();
        }
    }

    /// <summary>断网保护替身:只靠过滤层的状态和撤销提示由用例设定,巡检按队列给结果或抛异常。</summary>
    private sealed class FakeFirewall(List<string> order) : IKillSwitch
    {
        public bool HasPendingState { get; set; }
        public string? PendingMode { get; set; }
        public string? FilterOnlyStatus { get; set; }
        public string? LastRemoveWarning { get; set; }
        public Queue<object> PatrolResults { get; } = new();
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, AuthEndpoint? auth = null) { order.Add("apply"); return Task.CompletedTask; }
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, int realityPort, AuthEndpoint? auth = null) { order.Add("apply"); return Task.CompletedTask; }
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port) { order.Add("update"); return Task.CompletedTask; }
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, int realityPort) { order.Add("update"); return Task.CompletedTask; }
        public Task RemoveAsync() { order.Add("remove"); return Task.CompletedTask; }
        public Task<string?> RecoverAsync() { order.Add("recover"); return Task.FromResult<string?>(null); }
        public Task<PatrolReport> PatrolAsync(IReadOnlyList<string> expectedRules)
        {
            var next = PatrolResults.Count == 0 ? PatrolReport.Empty : PatrolResults.Dequeue();
            if (next is Exception failure) throw failure;
            return Task.FromResult((PatrolReport)next);
        }
    }

    private sealed class FakeTunnel(List<string> order) : ITunnelTransport
    {
        public event EventHandler? TunnelDown { add { } remove { } }
        public Task StartAsync(JsonElement configuration, CancellationToken token) { order.Add("start"); return Task.CompletedTask; }
        public void Stop() => order.Add("stop");
        public void Dispose() { }
    }
}
