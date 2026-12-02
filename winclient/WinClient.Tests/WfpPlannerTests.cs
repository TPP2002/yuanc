using System.Net;
using WinClient.Core.Firewall;
using Xunit;

namespace WinClient.Tests;

public sealed class WfpPlannerTests
{
    private static string ProgramPath => Path.GetFullPath("kernel.exe");
    private static IReadOnlyList<WfpFilterSpec> Plan(AuthEndpoint? auth = null) =>
        WfpPlanner.PlanGlobal([IPAddress.Parse("192.0.2.8")], ProgramPath, 24443, 443, auth);

    [Fact]
    public void GlobalHasExactlyTwentyFourInContractOrder()
    {
        var names = new[] {
            "Loopback-ConnectV4", "Loopback-ConnectV6", "Loopback-AcceptV4", "Loopback-AcceptV6",
            "Tun-ConnectV4", "Tun-ConnectV6", "Tun-AcceptV4", "Tun-AcceptV6",
            "Lan-ConnectV4", "Lan-ConnectV6", "Lan-AcceptV4", "Lan-AcceptV6",
            "Dhcp-ConnectV4", "Dhcp-AcceptV4", "Node-Tcp", "Node-Udp",
            "Block-ConnectV4", "Block-ConnectV6", "Block-AcceptV4", "Block-AcceptV6",
            "TunExit-ConnectV4", "TunExit-ConnectV6",
            "Dns53-ConnectV4", "Dns53-ConnectV6" };
        Assert.Equal(names.Select(n => "YuanC-WFP-" + n), Plan().Select(f => f.Name));
    }

    [Fact]
    public void AuthIsNarrowAndBetweenNodesAndBlocks()
    {
        var auth = new AuthEndpoint(IPAddress.Parse("192.0.2.9"), 8443, Path.GetFullPath("service.exe"));
        var plan = Plan(auth);
        Assert.Equal(25, plan.Count);
        Assert.Equal("YuanC-WFP-Node-Udp", plan[15].Name);
        Assert.Equal(new WfpFilterSpec("YuanC-WFP-Auth", WfpLayer.ConnectV4, WfpAction.Permit, 12,
            auth.Program, plan[16].RemoteAddresses, Protocol: "TCP", RemotePort: 8443), plan[16]);
        Assert.Equal(new[] { "192.0.2.9/32" }, plan[16].RemoteAddresses);
        Assert.Equal("YuanC-WFP-Block-ConnectV4", plan[17].Name);
    }

    [Fact]
    public void NodesAreDeduplicatedAndSortedAndPortsAreScoped()
    {
        var plan = WfpPlanner.PlanGlobal([IPAddress.Parse("192.0.2.9"), IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.9")], ProgramPath, 24443, 8443);
        foreach (var rule in plan.Where(f => f.Name.Contains("Node-")))
        {
            Assert.Equal(new[] { "192.0.2.1/32", "192.0.2.9/32" }, rule.RemoteAddresses);
            Assert.Equal(ProgramPath, rule.AppPath);
            Assert.Equal(WfpLayer.ConnectV4, rule.Layer);
            Assert.Equal(rule.Protocol == "TCP" ? 8443 : 24443, rule.RemotePort);
        }
    }

    [Fact]
    public void BlocksAreUnconditionalAndPermitsHaveHigherWeight()
    {
        var plan = Plan();
        Assert.Equal(8, plan.Count(f => f.Action == WfpAction.Block));
        foreach (var rule in plan.Where(f => f.Name.StartsWith("YuanC-WFP-Block-", StringComparison.Ordinal)))
            Assert.Equal(new WfpFilterSpec(rule.Name, rule.Layer, WfpAction.Block, 0), rule);
        foreach (var rule in plan.Where(f => f.Action == WfpAction.Permit))
            Assert.Equal(rule.Name.Contains("Lan-") || rule.Name.Contains("Dhcp-") ? (byte)10 : (byte)12, rule.Weight);
        Assert.All(plan.Take(4), f => Assert.True(f.Loopback));
        Assert.Equal(new[] { "172.19.0.1", "fdfe:dcba:9876::1", "172.19.0.1", "fdfe:dcba:9876::1" }, plan.Skip(4).Take(4).Select(f => f.LocalAddress));
        Assert.All(plan.Skip(12).Take(2), f => { Assert.Equal("UDP", f.Protocol); Assert.Equal(68, f.LocalPort); Assert.Equal(67, f.RemotePort); });
    }

    [Fact]
    public void DnsPortBlockSitsBetweenLanAndExactPermits()
    {
        var auth = new AuthEndpoint(IPAddress.Parse("192.0.2.9"), 8443, Path.GetFullPath("service.exe"));
        foreach (var plan in new[] { Plan(), Plan(auth) })
        {
            Assert.Equal(new WfpFilterSpec("YuanC-WFP-Dns53-ConnectV4", WfpLayer.ConnectV4, WfpAction.Block, 11,
                RemotePort: 53), plan[^2]);
            Assert.Equal(new WfpFilterSpec("YuanC-WFP-Dns53-ConnectV6", WfpLayer.ConnectV6, WfpAction.Block, 11,
                RemotePort: 53), plan[^1]);
            Assert.Equal(2, plan.Count(f => f.Name.Contains("Dns53")));
            Assert.True(WfpPlanner.ExactPermitWeight > WfpPlanner.DnsBlockWeight);
            Assert.True(WfpPlanner.DnsBlockWeight > WfpPlanner.PermitWeight);
            Assert.True(WfpPlanner.PermitWeight > WfpPlanner.BlockWeight);
            Assert.All(plan.Where(f => f.Name.Contains("Lan-") || f.Name.Contains("Dhcp-")),
                f => Assert.True(f.Weight < WfpPlanner.DnsBlockWeight));
            Assert.All(plan.Where(f => f.Action == WfpAction.Permit && !f.Name.Contains("Lan-") && !f.Name.Contains("Dhcp-")),
                f => Assert.True(f.Weight > WfpPlanner.DnsBlockWeight));
        }
    }

    [Fact]
    public void TunExitBlocksTunnelSourceOnPhysicalInterfaces()
    {
        var plan = Plan();
        var exits = plan.Where(f => f.Name.Contains("TunExit-")).ToArray();
        Assert.Equal(2, exits.Length);
        Assert.Equal(new[] { "YuanC-WFP-TunExit-ConnectV4", "YuanC-WFP-TunExit-ConnectV6" }, exits.Select(f => f.Name));
        Assert.Equal(new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV6 }, exits.Select(f => f.Layer));
        Assert.Equal(new[] { "172.19.0.1", "fdfe:dcba:9876::1" }, exits.Select(f => f.LocalAddress));
        foreach (var rule in exits)
        {
            Assert.Equal(WfpAction.Block, rule.Action);
            Assert.Equal(13, rule.Weight);
            Assert.Equal(WfpPlanner.TunExitBlockWeight, rule.Weight);
            Assert.Equal(new[] { 6, 23, 71, 131, 243, 244 }, rule.NextHopInterfaceTypes);
            Assert.Null(rule.AppPath);
            Assert.Null(rule.RemoteAddresses);
            Assert.Null(rule.Protocol);
            Assert.Null(rule.LocalPort);
            Assert.Null(rule.RemotePort);
            Assert.False(rule.Loopback);
        }
        Assert.True(WfpPlanner.TunExitBlockWeight > WfpPlanner.ExactPermitWeight);
        // 本产品的隧道网卡是 53、回环是 24,都不在名单里。
        Assert.DoesNotContain(53, WfpPlanner.TunExitInterfaceTypes);
        Assert.DoesNotContain(24, WfpPlanner.TunExitInterfaceTypes);
    }

    [Fact]
    public void AppsTunExitIsScopedToEachProgram()
    {
        var paths = new[] { ProgramPath, Path.GetFullPath("browser.exe") };
        var plan = WfpPlanner.PlanApps(paths);
        var exits = plan.Where(f => f.Name.StartsWith("YuanC-WFP-App", StringComparison.Ordinal)
            && f.Name.Contains("TunExit-")).ToArray();
        Assert.Equal(4, exits.Length);
        for (var i = 0; i < 2; i++)
        {
            var mine = exits.Skip(i * 2).Take(2).ToArray();
            Assert.Equal(new[] { "YuanC-WFP-App" + (i + 1) + "-TunExit-ConnectV4", "YuanC-WFP-App" + (i + 1) + "-TunExit-ConnectV6" },
                mine.Select(f => f.Name));
            Assert.Equal(new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV6 }, mine.Select(f => f.Layer));
            Assert.Equal(new[] { "172.19.0.1", "fdfe:dcba:9876::1" }, mine.Select(f => f.LocalAddress));
            Assert.All(mine, f => Assert.Equal(paths[i], f.AppPath));
            foreach (var rule in mine)
            {
                Assert.Equal(WfpAction.Block, rule.Action);
                Assert.Equal(13, rule.Weight);
                Assert.Equal(new[] { 6, 23, 71, 131, 243, 244 }, rule.NextHopInterfaceTypes);
            }
        }
    }

    [Fact]
    public void EveryTunPermitHasAMatchingExitBlock()
    {
        var expects = new List<IReadOnlyList<WfpFilterSpec>>
        {
            Plan(),
            WfpPlanner.PlanApps([ProgramPath, Path.GetFullPath("browser.exe")])
        };
        foreach (var plan in expects)
        {
            var permits = plan.Where(f => f.Action == WfpAction.Permit && f.LocalAddress is not null
                && f.Layer is WfpLayer.ConnectV4 or WfpLayer.ConnectV6).ToArray();
            Assert.NotEmpty(permits);
            foreach (var permit in permits)
                Assert.True(plan.Any(f => f.Action == WfpAction.Block && f.Layer == permit.Layer
                        && f.LocalAddress == permit.LocalAddress && f.AppPath == permit.AppPath
                        && f.Weight > permit.Weight && f.NextHopInterfaceTypes is not null),
                    "缺少与之对应的出口阻断:" + permit.Name);
        }
    }

    [Fact]
    public void AppsPlanBlocksDnsPortForWholePc()
    {
        var plan = WfpPlanner.PlanApps([ProgramPath, Path.GetFullPath("browser.exe")]);
        var dns = plan.Skip(plan.Count - 8).ToArray();
        Assert.Equal(new[]
        {
            "YuanC-WFP-Dns-Loopback-ConnectV4", "YuanC-WFP-Dns-Loopback-ConnectV6",
            "YuanC-WFP-Dns-Tun-ConnectV4", "YuanC-WFP-Dns-Tun-ConnectV6",
            "YuanC-WFP-Dns-TunExit-ConnectV4", "YuanC-WFP-Dns-TunExit-ConnectV6",
            "YuanC-WFP-Dns53-ConnectV4", "YuanC-WFP-Dns53-ConnectV6"
        }, dns.Select(f => f.Name));
        // 八条都不限定程序,只限定远端 53 端口。
        Assert.All(dns, f => Assert.Null(f.AppPath));
        Assert.All(dns, f => Assert.Equal(53, f.RemotePort));
        Assert.All(dns, f => Assert.Null(f.Protocol));
        Assert.All(dns, f => Assert.Null(f.RemoteAddresses));
        Assert.All(dns, f => Assert.Null(f.LocalPort));
        var loop = dns.Take(2).ToArray();
        Assert.All(loop, f => Assert.Equal(WfpAction.Permit, f.Action));
        Assert.All(loop, f => Assert.Equal(12, f.Weight));
        Assert.All(loop, f => Assert.True(f.Loopback));
        var tun = dns.Skip(2).Take(2).ToArray();
        Assert.All(tun, f => Assert.Equal(WfpAction.Permit, f.Action));
        Assert.All(tun, f => Assert.Equal(12, f.Weight));
        Assert.Equal(new[] { "172.19.0.1", "fdfe:dcba:9876::1" }, tun.Select(f => f.LocalAddress));
        var exits = dns.Skip(4).Take(2).ToArray();
        Assert.All(exits, f => Assert.Equal(WfpAction.Block, f.Action));
        Assert.All(exits, f => Assert.Equal(13, f.Weight));
        Assert.Equal(new[] { "172.19.0.1", "fdfe:dcba:9876::1" }, exits.Select(f => f.LocalAddress));
        foreach (var rule in exits) Assert.Equal(WfpPlanner.TunExitInterfaceTypes, rule.NextHopInterfaceTypes);
        Assert.Equal(new WfpFilterSpec("YuanC-WFP-Dns53-ConnectV4", WfpLayer.ConnectV4, WfpAction.Block, 11,
            RemotePort: 53), dns[6]);
        Assert.Equal(new WfpFilterSpec("YuanC-WFP-Dns53-ConnectV6", WfpLayer.ConnectV6, WfpAction.Block, 11,
            RemotePort: 53), dns[7]);
        // 不分程序的过滤器只允许是 53 端口这一档;权重只出现 0、10、11、12、13。
        Assert.All(plan, f => Assert.False(f.AppPath is null && f.RemotePort != 53));
        Assert.All(plan, f => Assert.Contains(f.Weight, new byte[] { 0, 10, 11, 12, 13 }));
    }

    [Fact]
    public void InvalidInputsMatchExistingValidation()
    {
        Assert.ThrowsAny<ArgumentException>(() => WfpPlanner.PlanGlobal([], ProgramPath, 443));
        Assert.ThrowsAny<ArgumentException>(() => WfpPlanner.PlanGlobal([IPAddress.IPv6Loopback], ProgramPath, 443));
        Assert.ThrowsAny<ArgumentException>(() => WfpPlanner.PlanGlobal([IPAddress.Loopback], "relative.exe", 443));
        Assert.ThrowsAny<ArgumentException>(() => WfpPlanner.PlanGlobal([IPAddress.Loopback], ProgramPath, 0));
        Assert.ThrowsAny<ArgumentException>(() => WfpPlanner.PlanGlobal([IPAddress.Loopback], ProgramPath, 443, 65536));
        foreach (var auth in new[] { new AuthEndpoint(IPAddress.IPv6Loopback, 443, ProgramPath), new AuthEndpoint(IPAddress.Loopback, 0, ProgramPath), new AuthEndpoint(IPAddress.Loopback, 443, "relative.exe") })
            Assert.ThrowsAny<ArgumentException>(() => Plan(auth));
    }

    [Fact]
    public void AppsHaveEightRulesEachAndNoGlobalBlock()
    {
        var paths = new[] { ProgramPath, Path.GetFullPath("browser.exe") };
        var plan = WfpPlanner.PlanApps(paths);
        Assert.Equal(24, plan.Count);
        for (var i = 0; i < 2; i++)
        {
            var rules = plan.Skip(i * 8).Take(8).ToArray();
            Assert.All(rules, f => Assert.Equal(paths[i], f.AppPath));
            Assert.Equal(new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV4, WfpLayer.ConnectV4, WfpLayer.ConnectV4, WfpLayer.ConnectV6, WfpLayer.ConnectV6, WfpLayer.ConnectV6, WfpLayer.ConnectV6 }, rules.Select(f => f.Layer));
            // 带网卡类型的 TunExit 阻断不在此列。
            Assert.All(rules.Where(f => f.Action == WfpAction.Block && !f.Name.Contains("TunExit-")), f => Assert.Equal(new WfpFilterSpec(f.Name, f.Layer, WfpAction.Block, 0, paths[i]), f));
        }
        Assert.Throws<ArgumentException>(() => WfpPlanner.PlanApps(Enumerable.Repeat(ProgramPath, 2081).ToArray()));
        Assert.Throws<ArgumentException>(() => WfpPlanner.PlanApps([]));
        Assert.Throws<ArgumentException>(() => WfpPlanner.PlanApps(["relative.exe"]));
    }

    [Fact]
    public void AppsAcceptsLargeFilterProgramList()
    {
        var programs = Enumerable.Range(1, 100).Select(i => Path.GetFullPath($"app{i}.exe")).ToArray();
        Assert.Equal(808, WfpPlanner.PlanApps(programs).Count);
        Assert.Equal(2080 * 8 + 8, WfpPlanner.PlanApps(Enumerable.Repeat(ProgramPath, 2080).ToArray()).Count);
        var empty = Assert.Throws<ArgumentException>(() => WfpPlanner.PlanApps([]));
        Assert.Equal("仅指定程序模式必须提供 1 到 2080 个程序的绝对路径。", empty.Message);
        Assert.Throws<ArgumentException>(() => WfpPlanner.PlanApps(Enumerable.Repeat(ProgramPath, 2081).ToArray()));
    }

    [Fact]
    public void LanIsExactlyPrivateLinkLocalMulticastAndBroadcast()
    {
        Assert.Equal(new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32" }, WfpPlanner.LanV4);
        Assert.Equal(new[] { "fe80::/10", "ff00::/8" }, WfpPlanner.LanV6);
        Assert.DoesNotContain("0.0.0.0/0", WfpPlanner.LanV4);
        Assert.DoesNotContain("::/0", WfpPlanner.LanV6);
    }
}
