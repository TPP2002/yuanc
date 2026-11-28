using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using WinClient.Core.Firewall;
using Xunit;

namespace WinClient.Tests;

public sealed class AuthPermitRefreshTests
{
    private static readonly IPAddress[] Ips = [IPAddress.Parse("192.0.2.5")];
    private static string KernelPath => Path.GetFullPath("sing-box.exe");
    private static string OldService => Path.GetFullPath("old/service.exe");
    private static string NewService => Path.GetFullPath("new/service.exe");
    private static AuthEndpoint Auth => new(IPAddress.Parse("192.0.2.1"), 8443, NewService);

    [Fact]
    public void RefreshAuthPlanIsTheAuthRuleFromFullPlan()
    {
        var auth = Auth;
        var refreshed = KillSwitchPlanner.RefreshAuth(auth);
        var plan = KillSwitchPlanner.Plan(Ips, KillSwitchPlanner.TunAlias, KernelPath, 24443, KillSwitchMode.Apply, auth: auth);
        var rule = Assert.IsType<AddRule>(Assert.Single(refreshed));
        Assert.Equal("YuanC-KS-Auth", rule.Name);
        var fromPlan = plan.OfType<AddRule>().Single(item => item.Name == "YuanC-KS-Auth");
        Assert.Equal(JsonSerializer.Serialize(fromPlan), JsonSerializer.Serialize(rule));
    }

    [Fact]
    public void RefreshAuthScriptRewritesOnlyAuthRuleAndRecord()
    {
        var script = KillSwitchPlanner.ToPowerShellScript(KillSwitchPlanner.RefreshAuth(Auth), "state.json", "audit.json");
        Assert.Contains("New-NetFirewallRule -Name 'YuanC-KS-Auth'", script);
        Assert.Contains("$_.Name -ne 'YuanC-KS-Auth'", script);
        Assert.Contains("if ($null -ne $state) { Write-State $state }", script);
        Assert.DoesNotContain("Set-NetFirewallProfile", script);
        Assert.DoesNotContain("YuanC-KS-Node", script);
    }

    [Fact]
    public async Task RefreshAuthRejectsBadEndpointBeforeTouchingSystem()
    {
        using var f = new Fixture();
        var auth = new AuthEndpoint(IPAddress.Parse("192.0.2.1"), 8443, "service.exe");
        await Assert.ThrowsAsync<ArgumentException>(() => f.Applier.RefreshAuthAsync(auth));
        Assert.Empty(f.Order);
    }

    [Fact]
    public async Task ChangedProgramRewritesFirewallRuleAndReinstallsFilters()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService);
        Assert.True(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal(new[] { "list", "install", "script" }, f.Order);
        Assert.Equal(KillSwitchPlanner.ToPowerShellScript(KillSwitchPlanner.RefreshAuth(Auth), f.Applier.StatePath, f.Applier.AuditPath), f.Runner.Script);
        var auth = Assert.Single(f.Engine.Policy, item => item.Name == "YuanC-WFP-Auth");
        Assert.Equal(NewService, auth.AppPath);
        Assert.Equal("192.0.2.1/32", Assert.Single(auth.RemoteAddresses!));
        Assert.Equal(8443, auth.RemotePort);
        var tcp = Assert.Single(f.Engine.Policy, item => item.Name == "YuanC-WFP-Node-Tcp");
        Assert.Equal(KernelPath, tcp.AppPath);
        Assert.Equal("192.0.2.5/32", Assert.Single(tcp.RemoteAddresses!));
        Assert.Equal(443, tcp.RemotePort);
        Assert.Equal(24443, Assert.Single(f.Engine.Policy, item => item.Name == "YuanC-WFP-Node-Udp").RemotePort);
    }

    [Fact]
    public async Task SameProgramDoesNothing()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, NewService);
        Assert.False(await f.Applier.RefreshAuthAsync(Auth));
        WriteRecord(f.Applier, NewService.ToUpperInvariant());
        Assert.False(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Empty(f.Order);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("apps")]
    [InlineData("broken")]
    public async Task NoRecordAppsModeOrBrokenRecordDoesNothing(string state)
    {
        using var f = new Fixture();
        if (state == "apps") WriteRecord(f.Applier, OldService, mode: "apps");
        else if (state == "broken") File.WriteAllText(f.Applier.StatePath, "not-json");
        Assert.False(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Empty(f.Order);
    }

    [Fact]
    public async Task RecordWithoutNodeRulesOnlyRewritesFirewallRule()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService, nodeRules: false);
        Assert.True(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal(new[] { "script" }, f.Order);
    }

    [Fact]
    public async Task EmptyFilterLayerIsNotReinstalled()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService);
        f.Engine.Names = [];
        Assert.True(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal(new[] { "list", "script" }, f.Order);
    }

    [Fact]
    public async Task OffSwitchSkipsFilterLayer()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService);
        File.WriteAllText(Path.Combine(f.Directory.Path, "wfp-off"), "");
        Assert.True(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal(new[] { "script" }, f.Order);
    }

    [Fact]
    public async Task FilterFailureStillRewritesFirewallRuleThenReports()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService);
        f.Engine.InstallError = Failure;
        var error = await Assert.ThrowsAsync<WfpUnavailableException>(() => f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal(KillSwitchApplier.WfpAuthRefreshFailed, error.Message);
        Assert.Equal(new[] { "list", "install", "script" }, f.Order);
    }

    [Fact]
    public async Task ScriptFailureKeepsOriginalError()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService);
        f.Runner.ExitCode = 1;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal("防火墙操作失败，恢复记录已保留，请联系管理员。", error.Message);
    }

    [Fact]
    public void RecordReaderAcceptsPowerShellArrayShapes()
    {
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "killswitch-state.json");
        var rules = new object[]
        {
            new Dictionary<string, object?>
            {
                ["Name"] = "YuanC-KS-Node-Tcp", ["Program"] = KernelPath, ["Service"] = null, ["LocalAddress"] = null,
                ["RemoteAddress"] = "192.0.2.5", ["Protocol"] = "TCP", ["LocalPort"] = null, ["RemotePort"] = "443"
            },
            new Dictionary<string, object?>
            {
                ["Name"] = "YuanC-KS-Node-Udp", ["Program"] = KernelPath, ["Service"] = null, ["LocalAddress"] = null,
                ["RemoteAddress"] = new[] { "192.0.2.5" }, ["Protocol"] = "UDP", ["LocalPort"] = null, ["RemotePort"] = "24443"
            },
            new Dictionary<string, object?>
            {
                ["Name"] = "YuanC-KS-Auth", ["Program"] = OldService, ["Service"] = null, ["LocalAddress"] = null,
                ["RemoteAddress"] = new[] { "192.0.2.1" }, ["Protocol"] = "TCP", ["LocalPort"] = null, ["RemotePort"] = "8443"
            }
        };
        var document = new Dictionary<string, object?>
        {
            ["mode"] = "global",
            ["rules"] = new Dictionary<string, object?> { ["value"] = rules, ["Count"] = 3 }
        };
        File.WriteAllText(path, JsonSerializer.Serialize(document), new UTF8Encoding(true));
        var record = KillSwitchRecord.Read(path);
        Assert.NotNull(record);
        Assert.Equal("global", record.Mode);
        var node = Assert.IsType<RecordedNode>(record.Node());
        Assert.Equal(KernelPath, node.Program);
        Assert.Equal("192.0.2.5", Assert.Single(node.Ips).ToString());
        Assert.Equal(443, node.RealityPort);
        Assert.Equal(24443, node.Hy2Port);
    }

    [Fact]
    public async Task PatrolAfterRefreshComparesAgainstReinstalledFilters()
    {
        using var f = new Fixture();
        WriteRecord(f.Applier, OldService);
        Assert.True(await f.Applier.RefreshAuthAsync(Auth));
        Assert.Equal(new[] { "list", "install", "script" }, f.Order);
        f.Order.Clear();
        await f.Applier.PatrolAsync([]);
        Assert.Equal(new[] { "list", "script" }, f.Order);
    }

    private static WfpException Failure => new("test", unchecked((int)0x80320001));

    /// <summary>照真记录的样子写一份恢复记录:三档配置档 + 两条节点放行 + 一条登录放行。</summary>
    private static void WriteRecord(KillSwitchApplier applier, string authProgram, bool nodeRules = true, string? mode = null)
    {
        var rules = new List<object>();
        if (nodeRules)
        {
            rules.Add(new
            {
                Name = "YuanC-KS-Node-Tcp", Program = KernelPath, Service = (string?)null, LocalAddress = (string?)null,
                RemoteAddress = new[] { "192.0.2.5" }, Protocol = "TCP", LocalPort = (string?)null, RemotePort = "443"
            });
            rules.Add(new
            {
                Name = "YuanC-KS-Node-Udp", Program = KernelPath, Service = (string?)null, LocalAddress = (string?)null,
                RemoteAddress = new[] { "192.0.2.5" }, Protocol = "UDP", LocalPort = (string?)null, RemotePort = "24443"
            });
        }
        rules.Add(new
        {
            Name = "YuanC-KS-Auth", Program = authProgram, Service = (string?)null, LocalAddress = (string?)null,
            RemoteAddress = new[] { "192.0.2.1" }, Protocol = "TCP", LocalPort = (string?)null, RemotePort = "8443"
        });
        var record = new Dictionary<string, object?>
        {
            ["applied"] = true,
            ["profiles"] = new object[]
            {
                new { Name = "Domain", DefaultOutboundAction = "Block", Enabled = true },
                new { Name = "Private", DefaultOutboundAction = "Block", Enabled = true },
                new { Name = "Public", DefaultOutboundAction = "Block", Enabled = true }
            },
            ["rules"] = rules
        };
        if (mode is not null) record["mode"] = mode;
        File.WriteAllText(applier.StatePath, JsonSerializer.Serialize(record));
    }

    private sealed class Fixture : IDisposable
    {
        public TempDirectory Directory { get; } = new();
        public List<string> Order { get; } = [];
        public Engine Engine { get; }
        public Runner Runner { get; }
        public KillSwitchApplier Applier { get; }
        public Fixture()
        {
            Engine = new(Order, WfpPlanner.PlanGlobal(Ips, KernelPath, 443).Select(item => item.Name).ToArray());
            Runner = new(Order);
            Applier = new KillSwitchApplier(Directory.Path, Runner, Engine);
        }
        public void Dispose() => Directory.Dispose();
    }

    private sealed class Engine(List<string> order, IReadOnlyList<string> names) : IWfpEngine
    {
        public WfpException? InstallError;
        public IReadOnlyList<WfpFilterSpec> Policy { get; private set; } = [];
        public IReadOnlyList<string> Names { get; set; } = names;
        public void Install(IReadOnlyList<WfpFilterSpec> filters)
        {
            order.Add("install");
            if (InstallError is not null) throw InstallError;
            Policy = filters;
            Names = filters.Select(item => item.Name).ToArray();
        }
        public void Remove() { order.Add("remove"); Policy = []; Names = []; }
        public IReadOnlyList<string> ListFilterNames() { order.Add("list"); return Names; }
    }

    private sealed class Runner(List<string> order) : ICommandRunner
    {
        public int ExitCode { get; set; }
        public string Output { get; set; } = "{\"reenforced\":[],\"newly_disabled\":[],\"missing_rules\":[]}";
        public string? Script { get; private set; }
        public Task<CommandResult> RunAsync(ProcessStartInfo startInfo, CancellationToken cancellationToken = default)
        { order.Add("script"); Script = startInfo.ArgumentList.Last(); return Task.FromResult(new CommandResult(ExitCode, Output)); }
    }
}
