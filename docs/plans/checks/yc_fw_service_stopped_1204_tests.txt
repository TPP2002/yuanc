using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using WinClient.Core.Client;
using WinClient.Core.Diagnostics;
using WinClient.Core.Firewall;
using WinClient.Core.State;
using Xunit;

namespace WinClient.Tests;

/// <summary>Windows 防火墙服务没在运行:套用脚本先退出、执行器认出退出码 4、控制器点名原因;诊断带服务细节,探测输出只含 ASCII。</summary>
public sealed class FirewallServiceStoppedTests
{
    private const string Restored = "连接失败，已恢复原来的网络，当前没有走澳洲出口。";
    private const string StopPendingMessage = "Windows 防火墙服务没在运行（状态：正在停止），断网保护用不了。请重启电脑后再连接；还不行，导出诊断发给管理员。";
    private static readonly IPAddress[] Ips = [IPAddress.Parse("192.0.2.5")];
    private static string ProgramPath => Path.GetFullPath("sing-box.exe");

    private static IReadOnlyList<FirewallAction>[] ApplyPlans() =>
    [
        KillSwitchPlanner.Plan(Ips, KillSwitchPlanner.TunAlias, ProgramPath, 8443, KillSwitchMode.Apply),
        KillSwitchPlanner.PlanApps([ProgramPath])
    ];

    private static string Script(IReadOnlyList<FirewallAction> actions, string directory) =>
        KillSwitchPlanner.ToPowerShellScript(actions, Path.Combine(directory, "killswitch-state.json"), Path.Combine(directory, "firewall-audit.json"));

    [Fact]
    public void OnlyApplyScriptsCheckServiceBeforeReadingProfiles()
    {
        foreach (var actions in ApplyPlans())
        {
            var script = Script(actions, "run");
            var check = script.IndexOf("YUANC-FW-SERVICE=", StringComparison.Ordinal);
            Assert.True(check >= 0, "套用脚本里没有服务检查");
            Assert.True(check < script.IndexOf("Get-NetFirewallProfile", StringComparison.Ordinal), "服务检查要在读配置档之前");
        }
        Assert.DoesNotContain("YUANC-FW-SERVICE=", Script(KillSwitchPlanner.Plan([], "", "", 0, KillSwitchMode.Remove), "run"));
        Assert.DoesNotContain("YUANC-FW-SERVICE=", Script(KillSwitchPlanner.UpdateNode(Ips, ProgramPath, 8443), "run"));
    }

    [Theory]
    [InlineData("StopPending")]
    [InlineData("Stopped")]
    [InlineData(null)]
    public void ApplyScriptsExitBeforeTouchingSystemWhenServiceNotRunning(string? service)
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var actions in ApplyPlans())
        {
            using var directory = new TempDirectory();
            var script = Script(actions, directory.Path);
            var (exit, output, error) = RunScript(Stubs(script, service) + script);
            Assert.True(exit == KillSwitchApplier.ServiceStoppedExitCode, $"退出码应为 4，实际 {exit}：{output}{error}");
            Assert.Equal(service ?? "Missing", KillSwitchApplier.ReadServiceStatus(output));
            Assert.DoesNotContain("NET-CALLED:", output);
            Assert.False(File.Exists(Path.Combine(directory.Path, "killswitch-state.json")), "服务没在运行时不该写恢复记录");
        }
    }

    [Fact]
    public void ApplyScriptsGoOnToReadProfilesWhenServiceRunning()
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var actions in ApplyPlans())
        {
            using var directory = new TempDirectory();
            var script = Script(actions, directory.Path);
            var (exit, output, error) = RunScript(Stubs(script, "Running") + script);
            Assert.True(exit != KillSwitchApplier.ServiceStoppedExitCode, "服务在运行时不该以 4 退出：" + output + error);
            Assert.Contains("NET-CALLED:Get-NetFirewallProfile", output);
            Assert.Equal("", KillSwitchApplier.ReadServiceStatus(output));
        }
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

    [Fact]
    public async Task ApplierTurnsExitFourIntoServiceStopped()
    {
        using var directory = new TempDirectory();
        var applier = new KillSwitchApplier(directory.Path, new ScriptedRunner(
            new CommandResult(4, "警告\r\nYUANC-FW-SERVICE=StopPending\r\n"),
            new CommandResult(4, "")));
        var stopped = await Assert.ThrowsAsync<FirewallServiceStoppedException>(() => applier.ApplyAsync(Ips, ProgramPath, 8443));
        Assert.Equal("StopPending", stopped.Status);
        Assert.Equal(StopPendingMessage, stopped.Message);
        Assert.IsAssignableFrom<FirewallIneffectiveException>(stopped);
        var unknown = await Assert.ThrowsAsync<FirewallServiceStoppedException>(() => applier.ApplyAppsAsync([ProgramPath]));
        Assert.Equal("", unknown.Status);
        Assert.Contains("（状态：不明）", unknown.Message);
    }

    [Theory]
    [InlineData("YUANC-FW-SERVICE=StopPending\r\n", "StopPending")]
    [InlineData("前面\nYUANC-FW-SERVICE=Stopped\n  YUANC-FW-SERVICE=Paused  \n", "Paused")]
    [InlineData("YUANC-FW-SERVICE=Abcdefghijabcdefghijabcdefghijab\n", "Abcdefghijabcdefghijabcdefghijab")]
    [InlineData("YUANC-FW-SERVICE=Abcdefghijabcdefghijabcdefghijabc\n", "")]
    [InlineData("YUANC-FW-SERVICE=Stop Pending\n", "")]
    [InlineData("YUANC-FW-SERVICE=正在停止\n", "")]
    [InlineData("YUANC-FW-SERVICE=\n", "")]
    [InlineData("没有这一行\n", "")]
    public void ReadServiceStatusTakesLastLineAndOnlyLetters(string output, string expected) =>
        Assert.Equal(expected, KillSwitchApplier.ReadServiceStatus(output));

    [Theory]
    [InlineData("Stopped", "已停止")]
    [InlineData("StopPending", "正在停止")]
    [InlineData("StartPending", "正在启动")]
    [InlineData("Paused", "已暂停")]
    [InlineData("PausePending", "正在暂停")]
    [InlineData("ContinuePending", "正在恢复")]
    [InlineData("Missing", "系统里没有这个服务")]
    [InlineData("Running", "不明")]
    [InlineData("", "不明")]
    public void StatusTextIsChinese(string status, string expected) =>
        Assert.Equal(expected, FirewallServiceStoppedException.StatusText(status));

    [Fact]
    public async Task FirstConnectNamesStoppedServiceAndRestoresNetwork()
    {
        var order = new List<string>();
        var journal = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var firewall = new FakeFirewall(order) { ApplyError = new FirewallServiceStoppedException("StopPending") };
        using var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()),
            firewall, new FakeTunnel(order), Path.GetFullPath("fake.exe"), TestData.Device, Never)
            { DelayWithPurposeAsync = (delay, token, _) => Never(delay, token), Journal = line => journal.Enqueue(line) };
        await controller.ConnectAsync();
        Assert.Equal(ConnectionState.Disconnected, controller.Snapshot.State);
        Assert.False(controller.Snapshot.ProtectionActive);
        Assert.Equal(Restored + "原因：" + StopPendingMessage, controller.Snapshot.Message);
        Assert.Contains("apply", order);
        Assert.Contains("remove", order);
        Assert.DoesNotContain("start", order);
        Assert.Contains("放弃并恢复：防火墙服务没在运行，撤销=成功", journal.ToArray());
    }

    [Fact]
    public async Task HeldProtectionKeepsTunnelWhenServiceStopped()
    {
        var order = new List<string>();
        var firewall = new FakeFirewall(order) { HasPendingState = true, ApplyError = new FirewallServiceStoppedException("StopPending") };
        using var controller = new ClientController(new PairingSessionSource(PairingTests.ValidPairing()),
            firewall, new FakeTunnel(order), Path.GetFullPath("fake.exe"), TestData.Device, Never)
            { DelayWithPurposeAsync = (delay, token, _) => Never(delay, token) };
        await controller.InitializeAsync(autoConnect: false, keepProtection: true);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        Assert.True(controller.Snapshot.ProtectionActive);
        Assert.Equal(new[] { "apply", "start" }, order);
        Assert.Contains("断网保护未能重新套用", controller.Snapshot.Message);
    }

    [Fact]
    public void AsciiJsonKeepsChineseAsEscapes()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (exit, output, error) = RunScript(FirewallStateProbe.AsciiJsonFunction
            + "ConvertTo-AsciiJson ([ordered]@{ alias = '以太网 2'; names = @('Windows Defender 防火墙'); n = 1 })");
        Assert.True(exit == 0, "脚本退出码不是 0：" + output + error);
        var last = LastLine(output);
        Assert.All(last, c => Assert.True(c <= '~', "输出里有非 ASCII 字符：" + last));
        var root = JsonNode.Parse(last)!;
        Assert.Equal("以太网 2", root["alias"]!.GetValue<string>());
        Assert.Equal("Windows Defender 防火墙", root["names"]![0]!.GetValue<string>());
        Assert.Equal(1, root["n"]!.GetValue<int>());
    }

    [Fact]
    public void ProbeScriptsEndWithAsciiJson()
    {
        foreach (var script in new[] { FirewallStateProbe.Script, NetworkStateProbe.Script })
        {
            Assert.Contains(FirewallStateProbe.AsciiJsonFunction, script);
            Assert.EndsWith("ConvertTo-AsciiJson $result", script);
        }
        foreach (var word in new[] { "service_start_type", "bfe_service", "service_events", "Get-WinEvent", "Service Control Manager" })
            Assert.Contains(word, FirewallStateProbe.Script);
    }

    [Fact]
    public void FirewallProbeReportsServiceDetailsAndMatchingEvents()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string stubs =
            "function Get-Service { param($Name) if ($Name -eq 'BFE') { [pscustomobject]@{ Status = 'Running'; StartType = 'Automatic'; DisplayName = '基本筛选引擎' } } else { [pscustomobject]@{ Status = 'StopPending'; StartType = 'Automatic'; DisplayName = 'Windows Defender 防火墙' } } }\n" +
            "function Get-NetFirewallProfile { }\n" +
            "function Get-NetFirewallRule { }\n" +
            "function Fake-Event($time, $id, $message, $values) { [pscustomobject]@{ TimeCreated = [datetime]::Parse($time, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal); Id = $id; Message = $message; Properties = @($values | ForEach-Object { [pscustomobject]@{ Value = $_ } }) } }\n" +
            "function Get-WinEvent { @(" +
            "(Fake-Event '2026-12-04T03:50:00Z' 7034 ('Windows Defender 防火墙 服务意外终止。' + [char]13 + [char]10 + '第二行') @('Windows Defender 防火墙', '1')), " +
            "(Fake-Event '2026-12-04T03:40:00Z' 7040 '别的服务' @('Print Spooler', 'Spooler')), " +
            "(Fake-Event '2026-12-04T03:30:00Z' 7040 ('长' * 400) @('Base', 'BFE'))) }\n";
        var (exit, output, error) = RunScript(stubs + FirewallStateProbe.Script);
        Assert.True(exit == 0, "脚本退出码不是 0：" + output + error);
        var last = LastLine(output);
        Assert.All(last, c => Assert.True(c <= '~', "输出里有非 ASCII 字符：" + last));
        var root = JsonNode.Parse(last)!;
        Assert.Equal("StopPending", root["service"]!.GetValue<string>());
        Assert.Equal("Automatic", root["service_start_type"]!.GetValue<string>());
        Assert.Equal("Running", root["bfe_service"]!.GetValue<string>());
        var events = root["service_events"]!.AsArray();
        Assert.Equal(2, events.Count);
        Assert.Equal("2026-12-04T03:50:00.0000000Z", events[0]!["time"]!.GetValue<string>());
        Assert.Equal(7034, events[0]!["id"]!.GetValue<int>());
        Assert.Equal("Windows Defender 防火墙 服务意外终止。", events[0]!["text"]!.GetValue<string>());
        Assert.Equal(7040, events[1]!["id"]!.GetValue<int>());
        Assert.Equal(new string('长', 300), events[1]!["text"]!.GetValue<string>());
        Assert.Equal(0, root["outbound_rules_total"]!.GetValue<int>());
    }

    [Fact]
    public void NetworkProbeScriptParsesInWindowsPowerShell()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var directory = new TempDirectory();
        var file = Path.Combine(directory.Path, "network.ps1");
        File.WriteAllText(file, NetworkStateProbe.Script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        var quoted = "'" + file.Replace("'", "''", StringComparison.Ordinal) + "'";
        var (exit, output, error) = RunScript("$t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile(" + quoted
            + ", [ref]$t, [ref]$e) | Out-Null; if ($e.Count -gt 0) { Write-Output $e[0].Message; exit 1 }; exit 0");
        Assert.True(exit == 0, "脚本语法错误：" + output + error);
    }

    [Fact]
    public async Task FirewallSectionIsRedacted()
    {
        using var directory = new TempDirectory();
        const string json = "{\"service\":\"StopPending\",\"service_events\":[{\"time\":\"2026-12-04T03:50:00.0000000Z\",\"id\":7034,\"text\":\"C:\\\\Users\\\\alice\\\\x 8.8.8.8\"}]}";
        var root = JsonNode.Parse(await DiagnosticsCollector.CollectAsync(new DiagnosticsSources
        {
            RunDirectory = directory.Path,
            Snapshot = () => new ClientSnapshot(ConnectionState.Disconnected, "未连接", "", false),
            Version = "0.1.12",
            Firewall = _ => Task.FromResult(new FirewallStateResult(json, null)),
            Now = () => DateTimeOffset.Parse("2026-12-04T04:00:00Z")
        }))!;
        var firewall = root["firewall"]!;
        Assert.DoesNotContain("alice", firewall.ToJsonString());
        Assert.DoesNotContain("8.8.8.8", firewall.ToJsonString());
        Assert.Equal("StopPending", firewall["service"]!.GetValue<string>());
        Assert.Equal("2026-12-04T03:50:00.0000000Z", firewall["service_events"]![0]!["time"]!.GetValue<string>());
        Assert.Equal(7034, firewall["service_events"]![0]!["id"]!.GetValue<int>());
    }

    private static Task Never(TimeSpan delay, CancellationToken token) => Task.Delay(Timeout.InfiniteTimeSpan, token);

    private static string LastLine(string output) =>
        output.Replace("\r\n", "\n").Split('\n').Select(line => line.Trim()).LastOrDefault(line => line.Length > 0) ?? "";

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

    private sealed class ScriptedRunner(params CommandResult[] results) : ICommandRunner
    {
        private readonly Queue<CommandResult> results = new(results);
        public Task<CommandResult> RunAsync(ProcessStartInfo startInfo, CancellationToken cancellationToken = default)
            => Task.FromResult(results.Count == 0 ? new CommandResult(0, "") : results.Dequeue());
    }

    private sealed class FakeFirewall(List<string> order) : IKillSwitch
    {
        public bool HasPendingState { get; set; }
        public string? PendingMode { get; set; }
        public Exception? ApplyError { get; set; }
        private Task Apply()
        {
            order.Add("apply");
            return ApplyError is null ? Task.CompletedTask : Task.FromException(ApplyError);
        }
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, AuthEndpoint? auth = null) => Apply();
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, int realityPort, AuthEndpoint? auth = null) => Apply();
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port) { order.Add("update"); return Task.CompletedTask; }
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, int realityPort) { order.Add("update"); return Task.CompletedTask; }
        public Task RemoveAsync() { order.Add("remove"); return Task.CompletedTask; }
        public Task<string?> RecoverAsync() { order.Add("recover"); return Task.FromResult<string?>(null); }
    }

    private sealed class FakeTunnel(List<string> order) : ITunnelTransport
    {
        public event EventHandler? TunnelDown { add { } remove { } }
        public Task StartAsync(JsonElement configuration, CancellationToken token) { order.Add("start"); return Task.CompletedTask; }
        public void Stop() => order.Add("stop");
        public void Dispose() { }
    }
}
