using System.Net;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using WinClient.Core.Client;
using WinClient.Core.Firewall;
using WinClient.Core.Network;
using WinClient.Core.Pairing;
using WinClient.Core.Diagnostics;
using WinClient.Core.EnvironmentSupport;
using WinClient.Core.Ipc;
using WinClient.Core.State;
using Xunit;

namespace WinClient.Tests;

public sealed class BypassTests
{
    [Fact]
    public void BypassSettingsKeepListsSeparate()
    {
        using var temp = new TempDirectory();
        var store = new RoutingSettingsStore(temp.Path);
        var policy = RoutingPolicy.Create("bypass", [@"C:\apps\one.exe"], true,
            [@"C:\direct\two.exe", @"c:\DIRECT\TWO.exe"]);
        store.Write(policy);
        var restored = store.Read();
        Assert.Equal(RoutingMode.Bypass, restored.Mode);
        Assert.Equal(new[] { @"C:\apps\one.exe" }, restored.Apps);
        Assert.Equal(new[] { @"C:\direct\two.exe" }, restored.Bypass);
    }

    [Fact]
    public void BypassFirewallPlansKernelPermit()
    {
        var program = Path.GetFullPath("sing-box.exe");
        var plan = KillSwitchPlanner.Plan([IPAddress.Parse("192.0.2.1")], "YuanC-TUN", program, 443,
            KillSwitchMode.Apply, kernelDirect: true);
        Assert.Equal(new RecordState("bypass"), plan[0]);
        var rule = Assert.Single(plan.OfType<AddRule>(), r => r.Name == KillSwitchPlanner.KernelDirectRule);
        Assert.Equal(program, rule.Program);
        Assert.Null(rule.RemoteAddress);
        Assert.Null(rule.Protocol);
        Assert.Null(rule.RemotePort);
        Assert.True(plan.ToList().IndexOf(rule) > plan.ToList().FindIndex(a => a is AddRule r && r.Name == "YuanC-KS-Lan"));
        Assert.True(plan.ToList().IndexOf(rule) < plan.ToList().FindIndex(a => a is VerifyProfiles));
        var script = KillSwitchPlanner.ToPowerShellScript(plan, "state.json", "audit.json");
        Assert.Contains("mode = 'bypass'", script);
        var line = Assert.Single(script.Split('\n').Where(s => s.StartsWith("New-NetFirewallRule -Name 'YuanC-KS-KernelDirect'")));
        Assert.DoesNotContain("-RemoteAddress", line);
        Assert.Contains(KillSwitchPlanner.KernelDirectRule, KillSwitchPlanner.ExpectedRuleNames(false, kernelDirect: true));
    }

    [Fact]
    public void BypassWfpPermitsOnlyKernelIpv4()
    {
        var program = Path.GetFullPath("sing-box.exe");
        var plan = WfpPlanner.PlanGlobal([IPAddress.Parse("192.0.2.1")], program, 443, kernelDirect: true);
        var rule = Assert.Single(plan, f => f.Name == "YuanC-WFP-KernelDirect");
        Assert.Equal(WfpLayer.ConnectV4, rule.Layer);
        Assert.Equal(WfpAction.Permit, rule.Action);
        Assert.Equal((byte)12, rule.Weight);
        Assert.Equal(program, rule.AppPath);
        Assert.Null(rule.RemoteAddresses);
        Assert.Null(rule.Protocol);
        Assert.Null(rule.RemotePort);
    }

    [Fact]
    public void BypassReaperKeepsKernelConnections()
    {
        var kernel = Path.GetFullPath("sing-box.exe");
        var entry = new TcpEntry(5, IPAddress.Parse("192.168.1.2"), 3000, IPAddress.Parse("8.8.8.8"), 443, 1, kernel);
        var policy = new ReapPolicy(false, [], kernel, [IPAddress.Parse("192.0.2.1")], null);
        Assert.Single(StaleConnectionPlanner.Select([entry], policy));
        Assert.Empty(StaleConnectionPlanner.Select([entry], policy with { KernelDirect = true }));
    }

    [Fact]
    public void BypassMissingFieldDefaultsToEmpty()
    {
        using var temp = new TempDirectory();
        File.WriteAllText(Path.Combine(temp.Path, "routing.json"), "{\"mode\":\"global\",\"apps\":[]}");
        Assert.Empty(new RoutingSettingsStore(temp.Path).Read().Bypass);
    }

    [Fact]
    public void BypassEmptyPreservesSerializedBytes()
    {
        using var temp = new TempDirectory();
        new RoutingSettingsStore(temp.Path).Write(RoutingPolicy.Create("global", []));
        Assert.Equal("{\"mode\":\"global\",\"apps\":[]}", File.ReadAllText(Path.Combine(temp.Path, "routing.json")));
    }

    [Theory]
    [InlineData("relative.exe")]
    [InlineData("C:\\bad.txt")]
    [InlineData("C:\\a\\..\\bad.exe")]
    public void BypassInvalidPathRejected(string path) => Assert.Equal("程序路径必须是以 .exe 结尾的完整路径。",
        Assert.Throws<ArgumentException>(() => RoutingPolicy.Create("bypass", [], bypass: [path])).Message);

    [Fact]
    public void BypassLimitRejected() => Assert.Equal("最多选择 32 个程序。",
        Assert.Throws<ArgumentException>(() => RoutingPolicy.Create("bypass", [], bypass: Enumerable.Range(0, 33).Select(i => $@"C:\a{i}.exe"))).Message);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BypassRendererOrdersRules(bool authenticated)
    {
        var input = LocalConfigRenderer.Render(TestData.Node());
        var policy = RoutingPolicy.Create("bypass", [], bypass: [RoutingTests.Chrome]);
        var auth = authenticated ? new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, RoutingTests.Service) : null;
        var result = RoutingRenderer.Render(input, policy, RoutingTests.Service, auth);
        var route = result.GetProperty("route");
        var rules = route.GetProperty("rules").EnumerateArray().ToArray();
        Assert.Equal("proxy", route.GetProperty("final").GetString());
        Assert.Equal("{\"action\":\"sniff\"}", rules[0].GetRawText());
        if (authenticated)
            Assert.Equal(JsonSerializer.SerializeToElement(new { process_path_regex = new[] { RoutingRenderer.PathPattern(RoutingTests.Service) },
                ip_cidr = new[] { "192.0.2.5/32" }, port = new[] { 8080 }, outbound = "direct" }).GetRawText(), rules[1].GetRawText());
        Assert.Equal("proxy", rules[^2].GetProperty("outbound").GetString());
        Assert.Equal(RoutingRenderer.PathPattern(RoutingTests.Service), rules[^2].GetProperty("process_path_regex")[0].GetString());
        Assert.Equal("direct", rules[^1].GetProperty("outbound").GetString());
        Assert.Equal(RoutingRenderer.PathPattern(RoutingTests.Chrome), rules[^1].GetProperty("process_path_regex")[0].GetString());
        Assert.Equal(JsonSerializer.SerializeToElement(new { process_path_regex = new[] { RoutingRenderer.PathPattern(RoutingTests.Service) }, outbound = "proxy" }).GetRawText(), rules[^2].GetRawText());
        Assert.Equal(JsonSerializer.SerializeToElement(new { process_path_regex = new[] { RoutingRenderer.PathPattern(RoutingTests.Chrome) }, outbound = "direct" }).GetRawText(), rules[^1].GetRawText());
        var original = input.GetProperty("route").GetProperty("rules").EnumerateArray().Select(r => r.GetRawText()).ToArray();
        Assert.Equal(original.Skip(1), rules.Skip(authenticated ? 2 : 1).Take(original.Length - 1).Select(r => r.GetRawText()));
        Assert.Equal(input.GetProperty("dns").GetRawText(), result.GetProperty("dns").GetRawText());
    }

    [Fact]
    public void BypassRendererRejectsEmpty() => Assert.Equal("指定程序直连模式至少要选一个程序。",
        Assert.Throws<InvalidDataException>(() => RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()), RoutingPolicy.Create("bypass", []), RoutingTests.Service)).Message);

    [Fact]
    public void BypassRendererRejectsUnprotectedDns()
    {
        var config = JsonNode.Parse(LocalConfigRenderer.Render(TestData.Node()).GetRawText())!;
        config["dns"]!["servers"]![0]!["detour"] = "direct";
        Assert.Equal("服务器配置里有不经隧道的域名服务器,无法启用指定程序直连模式。",
            Assert.Throws<InvalidDataException>(() => RoutingRenderer.Render(JsonSerializer.SerializeToElement(config), RoutingPolicy.Create("bypass", [], bypass: [RoutingTests.Chrome]), RoutingTests.Service)).Message);
    }

    [Fact]
    public void BypassRendererRejectsMissingDns()
    {
        var config = JsonNode.Parse(LocalConfigRenderer.Render(TestData.Node()).GetRawText())!.AsObject();
        config.Remove("dns");
        Assert.Equal("服务器配置缺少 DNS 设置。", Assert.Throws<InvalidDataException>(() =>
            RoutingRenderer.Render(JsonSerializer.SerializeToElement(config), RoutingPolicy.Create("bypass", [], bypass: [RoutingTests.Chrome]), RoutingTests.Service)).Message);
    }

    [Fact]
    public void BypassChildrenBeforeListInStore()
    {
        using var temp = new TempDirectory();
        var store = new RoutingSettingsStore(temp.Path);
        store.Write(RoutingPolicy.Create("bypass", [], false, [RoutingTests.Chrome]));
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(temp.Path, "routing.json")));
        Assert.Equal(new[] { "mode", "apps", "children", "bypass" }, document.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.False(store.Read().IncludeChildren);
    }

    [Fact]
    public void BypassWfpFalsePreservesOriginal()
    {
        var program = Path.GetFullPath("sing-box.exe");
        var ips = new[] { IPAddress.Parse("192.0.2.1") };
        Assert.Equal(JsonSerializer.Serialize(WfpPlanner.PlanGlobal(ips, program, 443)), JsonSerializer.Serialize(WfpPlanner.PlanGlobal(ips, program, 443, kernelDirect: false)));
    }

    [Theory]
    [InlineData(@"C:\bin\sing-box.exe", false)]
    [InlineData(@"C:\bin\other.exe", true)]
    [InlineData(null, null)]
    public void BypassLeakClassifiesOwners(string? process, bool? listed)
    {
        var local = IPAddress.Parse("192.168.1.5");
        var context = new LeakContext(new HashSet<IPAddress> { local }, new HashSet<IPAddress>(), null, false, [])
            { BypassMode = true, KernelPath = @"C:\bin\sing-box.exe" };
        var packet = new CapturedPacket(1, local, IPAddress.Parse("8.8.8.8"), "TCP", 5000, 443);
        var verdict = LeakClassifier.Classify([packet], context, _ => process);
        Assert.Equal(listed, Assert.Single(verdict.Suspicious).Listed);
        Assert.Equal(listed == false ? 0 : 1, LeakClassifier.ExitCode(verdict, true));
    }

    [Fact]
    public void BypassLeakFallsBackToKernelName()
    {
        var local = IPAddress.Parse("192.168.1.5");
        var context = new LeakContext(new HashSet<IPAddress> { local }, new HashSet<IPAddress>(), null, false, []) { BypassMode = true };
        var packet = new CapturedPacket(1, local, IPAddress.Parse("8.8.8.8"), "TCP", 5000, 443);
        Assert.Equal((bool?)false, Assert.Single(LeakClassifier.Classify([packet], context, _ => @"C:\x\SING-BOX.EXE").Suspicious).Listed);
    }

    [Fact]
    public void BypassLeakReportShowsDirectAsDesigned()
    {
        var options = new LeakCheckOptions(2, null, "", false, false, [], null) { BypassMode = true };
        var result = new LeakCheckResult(0, null, new LeakVerdict(1, 0, 0, 0, [new("TCP", "8.8.8.8", 443, "sing-box.exe", false, 1)]));
        Assert.Contains("\"mode\": \"bypass\"", LeakReportFormatter.Json(DateTime.Now, options, result));
        Assert.Contains("直连名单程序有 1 条直连，按设计直连", LeakReportFormatter.UiText(options, result, null, DateTime.Now));
    }

    [Fact]
    public void BypassLeakReportExcludesKernelFromSuspiciousCount()
    {
        var options = new LeakCheckOptions(2, null, "", false, false, [], null) { BypassMode = true };
        var verdict = new LeakVerdict(2, 0, 0, 0,
            [new("TCP", "8.8.8.8", 443, "sing-box.exe", false, 1), new("TCP", "1.1.1.1", 443, "other.exe", true, 1)]);
        var result = new LeakCheckResult(1, null, verdict);
        Assert.Contains("物理网卡上有不属于直连名单、也不是节点或鉴权的发往公网的流量。", LeakReportFormatter.Json(DateTime.Now, options, result));
        Assert.Contains("发现可疑流量：1 条，共 1 个包。", LeakReportFormatter.UiText(options, result, null, DateTime.Now));
    }

    [Fact]
    public void BypassSnapshotRoundTrips()
    {
        var snapshot = new ControlSnapshot(ConnectionState.Disconnected, "", "", false) { RoutingBypass = [RoutingTests.Chrome] };
        var decoded = ControlProtocol.DecodeResponse(ControlProtocol.Encode(new ControlResponse(1, true, Snapshot: snapshot)));
        Assert.Equal(snapshot.RoutingBypass, decoded.Snapshot!.RoutingBypass);
    }

    [Fact]
    public void BypassOldSnapshotDefaultsEmpty()
    {
        var decoded = ControlProtocol.DecodeResponse("{\"id\":1,\"ok\":true,\"snapshot\":{\"state\":\"Disconnected\",\"status\":\"\",\"message\":\"\",\"protection_active\":false}}");
        Assert.Empty(decoded.Snapshot!.RoutingBypass);
    }

    [Fact]
    public void BypassVerifyPageHasMode() => Assert.Contains("data-mode=\"bypass\"", BrowserVerifyPage.Html(new("bypass", true)));

    [Fact]
    public async Task BypassApplyAndNodeUpdateKeepPermitUntilGlobal()
    {
        using var temp = new TempDirectory();
        var engine = new BypassEngine();
        var applier = new KillSwitchApplier(temp.Path, new BypassRunner(), engine);
        var ips = new[] { IPAddress.Parse("192.0.2.1") };
        var program = Path.GetFullPath("sing-box.exe");
        await applier.ApplyBypassAsync(ips, program, 443, 443);
        Assert.Contains(engine.Policy, f => f.Name == "YuanC-WFP-KernelDirect");
        await applier.UpdateNodeAsync(ips, program, 443, 443);
        Assert.Contains(engine.Policy, f => f.Name == "YuanC-WFP-KernelDirect");
        await applier.ApplyAsync(ips, program, 443, 443);
        Assert.DoesNotContain(engine.Policy, f => f.Name == "YuanC-WFP-KernelDirect");
    }

    [Fact]
    public async Task BypassRefreshAuthReinstallsKernelPermit()
    {
        using var temp = new TempDirectory();
        var engine = new BypassEngine();
        var applier = new KillSwitchApplier(temp.Path, new BypassRunner(), engine);
        var kernel = Path.GetFullPath("sing-box.exe");
        var oldService = Path.GetFullPath("old.exe");
        var auth = new AuthEndpoint(IPAddress.Parse("192.0.2.2"), 8443, Path.GetFullPath("service.exe"));
        await applier.ApplyBypassAsync([IPAddress.Parse("192.0.2.1")], kernel, 443, 443);
        var rules = new object[]
        {
            new { Name = "YuanC-KS-Node-Tcp", Program = kernel, RemoteAddress = new[] { "192.0.2.1" }, RemotePort = "443" },
            new { Name = "YuanC-KS-Node-Udp", Program = kernel, RemoteAddress = new[] { "192.0.2.1" }, RemotePort = "443" },
            new { Name = "YuanC-KS-Auth", Program = oldService, RemoteAddress = new[] { "192.0.2.2" }, Protocol = "TCP", RemotePort = "8443" }
        };
        File.WriteAllText(applier.StatePath, JsonSerializer.Serialize(new { mode = "bypass", rules }));
        Assert.True(await applier.RefreshAuthAsync(auth));
        Assert.Contains(engine.Policy, f => f.Name == "YuanC-WFP-KernelDirect");
    }

    [Theory]
    [InlineData("none", "通过")]
    [InlineData("final", "未通过")]
    [InlineData("service", "未通过")]
    [InlineData("direct", "未通过")]
    public void BypassSelfCheckRejectsOtherDirectPaths(string mutation, string expected)
    {
        var routing = RoutingPolicy.Create("bypass", [], bypass: [RoutingTests.Chrome]);
        var config = JsonNode.Parse(RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()), routing, RoutingTests.Service).GetRawText())!;
        var route = config["route"]!;
        var rules = route["rules"]!.AsArray();
        if (mutation == "final") route["final"] = "direct";
        if (mutation == "service") rules.RemoveAt(rules.Count - 2);
        if (mutation == "direct") rules.Add(new JsonObject { ["outbound"] = "direct" });
        var input = new SelfCheckInput(null, "", "AU", false, false, EnvironmentSettingsStore.Default.Target,
            null, false, JsonSerializer.SerializeToElement(config), DateTimeOffset.UtcNow)
        { Routing = routing, ServiceProcessPath = RoutingTests.Service };
        var item = EnvironmentSelfCheck.Evaluate(input).Items.Single(i => i.Id == "no_direct_path");
        Assert.Equal(expected, item.Result);
        Assert.StartsWith("指定程序直连模式:", item.Detail);
    }

    private sealed class BypassEngine : IWfpEngine
    {
        public IReadOnlyList<WfpFilterSpec> Policy { get; private set; } = [];
        public void Install(IReadOnlyList<WfpFilterSpec> filters) => Policy = filters;
        public void Remove() => Policy = [];
        public IReadOnlyList<string> ListFilterNames() => Policy.Select(f => f.Name).ToArray();
    }
    private sealed class BypassRunner : ICommandRunner
    {
        public Task<CommandResult> RunAsync(ProcessStartInfo startInfo, CancellationToken cancellationToken = default) => Task.FromResult(new CommandResult(0, ""));
    }

    [Fact]
    public void BypassLeakKernelLocation()
    {
        Assert.Equal(((string?)@"D:\k\sb.exe", (string?)null), LeakCheckPlan.KernelLocation(@"D:\k\sb.exe", @"C:\PD"));
        Assert.Equal(((string?)null, (string?)@"C:\PD\YuanC\bin"), LeakCheckPlan.KernelLocation(null, @"C:\PD"));
        Assert.Equal(((string?)null, (string?)@"C:\PD\YuanC\bin"), LeakCheckPlan.KernelLocation("  ", @"C:\PD"));
    }

    [Theory]
    [InlineData(@"C:\PD\YuanC\bin\1.14.7\sing-box.exe", false)]
    [InlineData(@"c:\pd\yuanc\BIN\1.14.7\SING-BOX.EXE", false)]
    [InlineData(@"C:\PD\YuanC\bin\sing-box.exe", false)]
    [InlineData(@"C:\PD\YuanC\bin\1.14.7\other.exe", true)]
    [InlineData(@"C:\Other\sing-box.exe", true)]
    [InlineData(@"C:\PD\YuanC\bin\a\b\sing-box.exe", true)]
    [InlineData(@"C:\PD\YuanC\binx\1\sing-box.exe", true)]
    [InlineData(null, null)]
    public void BypassLeakKernelRoot(string? process, bool? listed)
    {
        var local = IPAddress.Parse("192.168.1.5");
        var context = new LeakContext(new HashSet<IPAddress> { local }, new HashSet<IPAddress>(), null, false, [])
            { BypassMode = true, KernelRoot = @"C:\PD\YuanC\bin", KernelPath = null };
        var packet = new CapturedPacket(1, local, IPAddress.Parse("8.8.8.8"), "TCP", 5000, 443);
        var verdict = LeakClassifier.Classify([packet], context, _ => process);
        Assert.Equal(listed, Assert.Single(verdict.Suspicious).Listed);
        Assert.Equal(listed == false ? 0 : 1, LeakClassifier.ExitCode(verdict, true));
    }

    [Fact]
    public void BypassLeakKernelPathWinsOverName()
    {
        var local = IPAddress.Parse("192.168.1.5");
        var context = new LeakContext(new HashSet<IPAddress> { local }, new HashSet<IPAddress>(), null, false, [])
            { BypassMode = true, KernelPath = @"C:\PD\YuanC\bin\1.14.7\sing-box.exe", KernelRoot = null };
        var packet = new CapturedPacket(1, local, IPAddress.Parse("8.8.8.8"), "TCP", 5000, 443);
        var verdict = LeakClassifier.Classify([packet], context, _ => @"C:\Other\sing-box.exe");
        Assert.Equal((bool?)true, Assert.Single(verdict.Suspicious).Listed);
    }

    [Fact]
    public async Task BypassLeakCapturePassesKernelRoot()
    {
        using var temp = new TempDirectory();
        var bin = Path.Combine(temp.Path, "bin");
        var kernel = Path.Combine(bin, "1.14.7", "sing-box.exe");
        var local = IPAddress.Parse("192.168.1.5");
        var remote = IPAddress.Parse("74.125.250.129");
        var runner = new BypassCaptureRunner(PcapBuilder.File(PcapBuilder.Shb(), PcapBuilder.Idb(1),
            PcapBuilder.Epb(PcapBuilder.Ipv4("192.168.1.5", "74.125.250.129", 6, 50000, 443))));
        var tcp = new BypassTcpTable([new TcpEntry(5, local, 50000, remote, 443, 9, kernel)]);
        var options = new LeakCheckOptions(1, "13.237.1.2", Path.Combine(temp.Path, "out"), false, false, [], null)
            { BypassMode = true, KernelRoot = bin, KernelPath = null };
        var result = await new LeakCapture(runner, tcp, new BypassUdpTable([]), () => new HashSet<IPAddress> { local },
            BypassNoDelay, () => new HashSet<ulong>()).RunAsync(options, CancellationToken.None);
        Assert.Equal(0, result.ExitCode);
        var flow = Assert.Single(result.Verdict!.Suspicious);
        Assert.Equal(kernel, flow.Process);
        Assert.False(flow.Listed);
    }

    private static Task BypassNoDelay(TimeSpan span, CancellationToken token) => Task.CompletedTask;

    private sealed class BypassTcpTable(IReadOnlyList<TcpEntry> rows) : ITcpTable
    {
        public IReadOnlyList<TcpEntry> Snapshot() => rows;
        public bool Reset(TcpEntry entry) => false;
    }

    private sealed class BypassUdpTable(IReadOnlyList<UdpEntry> rows) : IUdpTable
    {
        public IReadOnlyList<UdpEntry> Snapshot() => rows;
    }

    private sealed class BypassCaptureRunner(byte[] pcap) : ICommandRunner
    {
        public Task<CommandResult> RunAsync(ProcessStartInfo startInfo, CancellationToken cancellationToken = default)
        {
            var verb = startInfo.ArgumentList[0];
            if (verb == "etl2pcap")
                File.WriteAllBytes(startInfo.ArgumentList[startInfo.ArgumentList.IndexOf("--out") + 1], pcap);
            if (verb == "start")
                File.WriteAllText(startInfo.ArgumentList[startInfo.ArgumentList.IndexOf("--file-name") + 1], "etl");
            return Task.FromResult(new CommandResult(0, ""));
        }
    }

    private const string BypassLeakProbe = @"C:\t\probe.exe";
    private const string BypassLeakKernel = @"C:\PD\YuanC\bin\1.14.7\sing-box.exe";
    private const string BypassLeakRemoteIp = "149.112.112.112";
    private const string BypassLeakLocalIp = "192.168.1.5";
    private const string BypassLeakTunnelIp = "172.19.0.1";

    private static TcpEntry BypassLeakTunnelEntry() =>
        new(5, IPAddress.Parse(BypassLeakTunnelIp), 50000, IPAddress.Parse(BypassLeakRemoteIp), 443, 9, BypassLeakProbe);

    private static TcpEntry BypassLeakPhysicalEntry(string kernel) =>
        new(5, IPAddress.Parse(BypassLeakLocalIp), 50000, IPAddress.Parse(BypassLeakRemoteIp), 443, 10, kernel);

    [Fact]
    public void BypassLeakOwnerIgnoresTunnelSide()
    {
        var sampler = new ConnectionOwnerSampler(new BypassLeakTcpTable([BypassLeakTunnelEntry()]), new BypassUdpTable([]));
        sampler.Sample();
        var packet = new CapturedPacket(1, IPAddress.Parse(BypassLeakLocalIp), IPAddress.Parse(BypassLeakRemoteIp), "TCP", 50000, 443);
        Assert.Null(sampler.Owner(packet));
    }

    [Theory]
    [InlineData(0)] // 表里隧道一侧在前、内核那条在后
    [InlineData(1)] // 表里内核那条在前、隧道一侧在后
    [InlineData(2)] // 分两次采样:先采到内核那条,后采到 probe 那条
    public void BypassLeakOwnerPrefersMatchingLocal(int order)
    {
        const string kernel = BypassLeakKernel;
        var tunnel = BypassLeakTunnelEntry();
        var physical = BypassLeakPhysicalEntry(kernel);
        var table = order switch
        {
            0 => new BypassLeakTcpTable([tunnel, physical]),
            1 => new BypassLeakTcpTable([physical, tunnel]),
            _ => new BypassLeakTcpTable([physical], [tunnel])
        };
        var sampler = new ConnectionOwnerSampler(table, new BypassUdpTable([]));
        for (var i = 0; i < (order == 2 ? 2 : 1); i++) sampler.Sample();
        var local = IPAddress.Parse(BypassLeakLocalIp);
        var remote = IPAddress.Parse(BypassLeakRemoteIp);
        Assert.Equal(kernel, sampler.Owner(new CapturedPacket(1, local, remote, "TCP", 50000, 443)));
        Assert.Equal(kernel, sampler.Owner(new CapturedPacket(1, remote, local, "TCP", 443, 50000)));
    }

    [Fact]
    public async Task BypassLeakOwnerEndToEnd()
    {
        using var temp = new TempDirectory();
        var bin = Path.Combine(temp.Path, "bin");
        var kernel = Path.Combine(bin, "1.14.7", "sing-box.exe");
        var local = IPAddress.Parse(BypassLeakLocalIp);
        var runner = new BypassCaptureRunner(PcapBuilder.File(PcapBuilder.Shb(), PcapBuilder.Idb(1),
            PcapBuilder.Epb(PcapBuilder.Ipv4(BypassLeakLocalIp, BypassLeakRemoteIp, 6, 50000, 443))));
        var tcp = new BypassLeakTcpTable([BypassLeakPhysicalEntry(kernel), BypassLeakTunnelEntry()]);
        var options = new LeakCheckOptions(1, "13.237.1.2", Path.Combine(temp.Path, "out"), false, false, [], null)
            { BypassMode = true, KernelRoot = bin, KernelPath = null };
        var result = await new LeakCapture(runner, tcp, new BypassUdpTable([]), () => new HashSet<IPAddress> { local },
            BypassNoDelay, () => new HashSet<ulong>()).RunAsync(options, CancellationToken.None);
        Assert.Equal(0, result.ExitCode);
        var flow = Assert.Single(result.Verdict!.Suspicious);
        Assert.Equal(kernel, flow.Process);
        Assert.False(flow.Listed);
    }

    // 按采样次序依次返回给定的连接表快照;采样次数超过给的份数时一直返回最后一份。
    private sealed class BypassLeakTcpTable(params IReadOnlyList<TcpEntry>[] samples) : ITcpTable
    {
        private int index;
        public IReadOnlyList<TcpEntry> Snapshot() => samples[Math.Min(index++, samples.Length - 1)];
        public bool Reset(TcpEntry entry) => false;
    }
}
