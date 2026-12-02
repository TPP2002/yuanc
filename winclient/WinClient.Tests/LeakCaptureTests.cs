using System.Diagnostics;
using System.Net;
using System.Text.Json;
using WinClient.Core.Diagnostics;
using WinClient.Core.Firewall;
using WinClient.Core.Network;
using Xunit;

namespace WinClient.Tests;

public sealed class LeakCaptureTests
{
    private static readonly IPAddress Local = IPAddress.Parse("192.168.1.5");
    private static readonly IPAddress NodeIp = IPAddress.Parse("13.237.1.2");
    private const string Google = "74.125.250.129";
    private const string DnsHint = "其中发往局域网 53 端口的是域名查询:路由器会把它转给所在地运营商的解析器。";

    private static CapturedPacket Tcp(string src, string dst, int sp, int dp) =>
        new(1, IPAddress.Parse(src), IPAddress.Parse(dst), "TCP", sp, dp);
    private static CapturedPacket Udp(string src, string dst, int sp, int dp) =>
        new(1, IPAddress.Parse(src), IPAddress.Parse(dst), "UDP", sp, dp);

    private static LeakContext Context(IPEndPoint? auth = null, bool apps = false, params string[] list) =>
        new(new HashSet<IPAddress> { Local, IPAddress.Parse("2409:8a00::5") },
            new HashSet<IPAddress> { NodeIp }, auth, apps, list);

    [Fact]
    public void BareIpTunnelPacketsAreTunnel()
    {
        // 链路类型标成以太网、实际没有以太网头的隧道包,解析后都算隧道内。
        var file = PcapBuilder.File(PcapBuilder.Shb(), PcapBuilder.Idb(1),
            PcapBuilder.Epb(PcapBuilder.Ipv4("172.19.0.1", "8.8.8.8", 6, 50000, 443)),
            PcapBuilder.Epb(PcapBuilder.Ipv4("8.0.1.2", "172.19.0.1", 6, 443, 50000)),
            PcapBuilder.Epb(PcapBuilder.Ipv6("fdfe:dcba:9876::1", "2606:4700::1111", 17, 5000, 53)));
        var packets = PcapNgReader.Read(new MemoryStream(file)).ToList();
        Assert.Equal(3, packets.Count);
        var context = new LeakContext(
            new HashSet<IPAddress> { IPAddress.Parse("172.19.0.1"), IPAddress.Parse("fdfe:dcba:9876::1") },
            new HashSet<IPAddress> { IPAddress.Parse("203.0.113.9") }, null, false, []);
        var verdict = LeakClassifier.Classify(packets, context, _ => null);
        Assert.Equal(3, verdict.Tunnel);
        Assert.Equal(0, verdict.Unparsed);
        Assert.Empty(verdict.Suspicious);
    }

    [Fact]
    public void TunnelSourceLeavingPhysicalIsSuspicious()
    {
        // 源地址是隧道地址,帧却是从物理网卡发出去的,是真泄漏。
        var verdict = LeakClassifier.Classify(
        [
            Tcp("172.19.0.1", "8.8.8.8", 50000, 443) with { FromThisPc = true },
            Tcp("172.19.0.1", "8.8.8.8", 50000, 443) with { FromThisPc = true }
        ], Context(), _ => null);
        var flow = Assert.Single(verdict.Suspicious);
        Assert.Equal("TCP", flow.Protocol);
        Assert.Equal("8.8.8.8", flow.Remote);
        Assert.Equal(443, flow.RemotePort);
        Assert.Equal(2, flow.Count);
        Assert.Equal(0, verdict.Tunnel);
        Assert.Equal(1, LeakClassifier.ExitCode(verdict, false));
        Assert.DoesNotContain("172.19.0.1", JsonSerializer.Serialize(verdict));
    }

    [Fact]
    public void TunnelSourceWithoutEthernetStaysTunnel()
    {
        // 没有以太网头,分不出是不是从物理网卡发出,照旧算隧道内。
        var verdict = LeakClassifier.Classify(
        [
            Tcp("172.19.0.1", "8.8.8.8", 50000, 443),
            Tcp("172.19.0.1", "8.8.8.8", 50000, 443)
        ], Context(), _ => null);
        Assert.Empty(verdict.Suspicious);
        Assert.Equal(2, verdict.Tunnel);
        Assert.Equal(0, LeakClassifier.ExitCode(verdict, false));
    }

    [Fact]
    public void TunnelV6SourceLeavingPhysicalIsSuspicious()
    {
        var verdict = LeakClassifier.Classify(
        [
            Udp("fdfe:dcba:9876::1", "2606:4700::1111", 50000, 443) with { FromThisPc = true }
        ], Context(), _ => null);
        var flow = Assert.Single(verdict.Suspicious);
        Assert.Equal("2606:4700::1111", flow.Remote);
        Assert.Equal(0, verdict.Tunnel);
        Assert.Equal(1, LeakClassifier.ExitCode(verdict, false));
    }

    [Fact]
    public void TunnelToTunnelStaysTunnel()
    {
        // 两端都在隧道网段,目的端也是隧道地址,仍是隧道内。
        var verdict = LeakClassifier.Classify(
        [
            Tcp("172.19.0.1", "172.19.0.2", 50000, 443) with { FromThisPc = true }
        ], Context(), _ => null);
        Assert.Equal(1, verdict.Tunnel);
        Assert.Empty(verdict.Suspicious);
    }

    [Fact]
    public void TunnelSourceToNodeLeavingPhysicalIsAllowed()
    {
        // 从物理网卡发给节点的不算泄漏,照常按节点放行。
        var verdict = LeakClassifier.Classify(
        [
            Tcp("172.19.0.1", NodeIp.ToString(), 50000, 443) with { FromThisPc = true }
        ], Context(), _ => null);
        Assert.Empty(verdict.Suspicious);
        Assert.Equal(0, verdict.Tunnel);
    }

    [Fact]
    public void TunnelAndLanAndNodeTrafficIsAllowed()
    {
        var verdict = LeakClassifier.Classify(
        [
            Tcp("172.19.0.1", "8.8.8.8", 1000, 443),
            Tcp("192.168.1.5", "192.168.1.1", 2000, 445),
            Tcp("192.168.1.5", "13.237.1.2", 3000, 443),
            new CapturedPacket(1, IPAddress.Parse("fdfe:dcba:9876::1"), IPAddress.Parse("2606:4700::1111"), "UDP", 1, 2),
            new CapturedPacket(1, null, null, "OTHER", 0, 0)
        ], Context(), _ => null);
        Assert.Equal(5, verdict.Total);
        Assert.Equal(2, verdict.Tunnel);
        Assert.Equal(2, verdict.Allowed);
        Assert.Equal(1, verdict.Unparsed);
        Assert.Empty(verdict.Suspicious);
    }

    [Fact]
    public void PublicNonNodeTrafficIsSuspicious()
    {
        var verdict = LeakClassifier.Classify(
        [
            Udp("192.168.1.5", Google, 50000, 19302), Udp("192.168.1.5", Google, 50000, 19302),
            Tcp(Google, "192.168.1.5", 443, 50100), Tcp("192.168.1.5", "8.8.8.8", 50200, 443)
        ], Context(), packet => packet.SourcePort == 50000 ? "C:\\Apps\\chrome.exe" : null);
        Assert.Equal(2, verdict.Suspicious.Count);
        var stun = Assert.Single(verdict.Suspicious, flow => flow.RemotePort == 19302);
        Assert.Equal(new SuspiciousFlow("UDP", Google, 19302, "C:\\Apps\\chrome.exe", null, 2), stun);
        Assert.Contains(verdict.Suspicious, flow => flow.Remote == "8.8.8.8" && flow.RemotePort == 443);
        Assert.Equal(1, verdict.Inbound);
        Assert.Equal(0, verdict.Allowed);
    }

    [Fact]
    public void InboundFromPublicIsCountedNotSuspicious()
    {
        // 对方发来的包只计个数:不进可疑,也不进放行。
        var verdict = LeakClassifier.Classify(
        [
            Tcp(Google, "192.168.1.5", 443, 50100), Tcp(Google, "192.168.1.5", 443, 50100),
            Udp("8.8.8.8", "192.168.1.5", 53, 50200)
        ], Context(), _ => null);
        Assert.Empty(verdict.Suspicious);
        Assert.Equal(3, verdict.Inbound);
        Assert.Equal(0, verdict.Allowed);
        Assert.Equal(0, LeakClassifier.ExitCode(verdict, false));
    }

    [Fact]
    public void OutboundOfSameFlowStillSuspicious()
    {
        var verdict = LeakClassifier.Classify(
        [
            Tcp(Google, "192.168.1.5", 443, 50100),
            Tcp("192.168.1.5", Google, 50100, 443)
        ], Context(), _ => null);
        var flow = Assert.Single(verdict.Suspicious);
        Assert.Equal(1, flow.Count);
        Assert.Equal(1, verdict.Inbound);
        Assert.Equal(1, LeakClassifier.ExitCode(verdict, false));
    }

    [Fact]
    public void PacketToOldPublicIpv6IsInbound()
    {
        var toOld = new CapturedPacket(1, IPAddress.Parse("2606:4700::1111"), IPAddress.Parse("2409:8a00::99"), "TCP", 443, 50100)
        {
            ToThisPc = true
        };
        var verdict = LeakClassifier.Classify([toOld], Context(), _ => null);
        Assert.Empty(verdict.Suspicious);
        Assert.Equal(1, verdict.Inbound);
        Assert.DoesNotContain("2409:8a00", JsonSerializer.Serialize(verdict));

        // 没有以太网头、分不清方向时照旧算可疑。
        var unknown = toOld with { ToThisPc = false };
        var again = LeakClassifier.Classify([unknown], Context(), _ => null);
        Assert.Single(again.Suspicious);
        Assert.Equal(0, again.Inbound);
    }

    [Fact]
    public void OutboundFromOldPublicIpv6IsSuspicious()
    {
        var verdict = LeakClassifier.Classify(
        [
            new CapturedPacket(1, IPAddress.Parse("2409:8a00::99"), IPAddress.Parse("2606:4700::1111"), "TCP", 50100, 443)
        ], Context(), _ => null);
        var flow = Assert.Single(verdict.Suspicious);
        Assert.Equal("2606:4700::1111", flow.Remote);
        Assert.DoesNotContain("2409:8a00", JsonSerializer.Serialize(verdict));
    }

    [Fact]
    public void BridgedGuestOutboundStaysSuspicious()
    {
        // 虚拟机经桥接发出去的包,源不是本机网卡也要报。
        var verdict = LeakClassifier.Classify(
        [
            Tcp("192.168.1.77", "8.8.8.8", 50000, 443) with { ToThisPc = true }
        ], Context(), _ => null);
        Assert.Single(verdict.Suspicious);
        Assert.Equal(0, verdict.Inbound);
    }

    [Fact]
    public async Task CaptureMarksPacketsToThisPc()
    {
        using var dir = new TempDirectory();
        var frame = PcapBuilder.Ethernet(PcapBuilder.Ipv6("2606:4700::1111", "2409:8a00::99", 6, 443, 50100), 0x86DD);
        // 目的网卡地址是本机、源不是;直接改帧头,不动 PcapBuilder。
        new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 }.CopyTo(frame, 0);
        new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 }.CopyTo(frame, 6);
        var runner = new FakeRunner { Pcap = Pcap(frame) };
        var known = await new LeakCapture(runner, new FakeTcp([]), new FakeUdp([]),
            () => new HashSet<IPAddress> { Local }, NoDelay, () => new HashSet<ulong> { 0x020000000001UL })
            .RunAsync(Options(dir.Path), CancellationToken.None);
        Assert.Equal(0, known.ExitCode);
        Assert.Equal(1, known.Verdict!.Inbound);
        Assert.Empty(known.Verdict.Suspicious);

        var unknown = await new LeakCapture(runner, new FakeTcp([]), new FakeUdp([]),
            () => new HashSet<IPAddress> { Local }, NoDelay, () => new HashSet<ulong>())
            .RunAsync(Options(dir.Path), CancellationToken.None);
        Assert.Equal(1, unknown.ExitCode);
    }

    [Fact]
    public async Task CaptureReportsTunnelSourceOnPhysical()
    {
        using var dir = new TempDirectory();
        var frame = PcapBuilder.Ethernet(PcapBuilder.Ipv4("172.19.0.1", "8.8.8.8", 6, 50000, 443), 0x0800);
        // 源网卡地址是本机、目的不是;直接改帧头,不动 PcapBuilder。
        new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 }.CopyTo(frame, 0);
        new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 }.CopyTo(frame, 6);
        // 同一个文件里再放一个同样内容的裸 IP 包,它没有以太网头,仍算隧道内。
        var bare = PcapBuilder.Ipv4("172.19.0.1", "8.8.8.8", 6, 50000, 443);
        var runner = new FakeRunner { Pcap = Pcap(frame, bare) };
        var result = await new LeakCapture(runner, new FakeTcp([]), new FakeUdp([]),
            () => new HashSet<IPAddress> { Local }, NoDelay, () => new HashSet<ulong> { 0x020000000001UL })
            .RunAsync(Options(dir.Path), CancellationToken.None);
        Assert.Equal(1, result.ExitCode);
        var flow = Assert.Single(result.Verdict!.Suspicious);
        Assert.Equal("8.8.8.8", flow.Remote);
        Assert.Equal(443, flow.RemotePort);
        Assert.Equal(1, flow.Count);
        Assert.Equal(1, result.Verdict.Tunnel);
    }

    [Fact]
    public void AuthAllowedOnlyOnItsPort()
    {
        var auth = new IPEndPoint(IPAddress.Parse("52.1.1.1"), 8443);
        var verdict = LeakClassifier.Classify(
        [
            Tcp("192.168.1.5", "52.1.1.1", 1, 8443), Tcp("192.168.1.5", "52.1.1.1", 2, 443),
            Udp("192.168.1.5", "52.1.1.1", 3, 8443)
        ], Context(auth), _ => null);
        Assert.Equal(1, verdict.Allowed);
        Assert.Equal(2, verdict.Suspicious.Count);
        Assert.DoesNotContain(verdict.Suspicious, flow => flow.Protocol == "TCP" && flow.RemotePort == 8443);
    }

    [Fact]
    public void LanDnsQueryIsSuspiciousInGlobalMode()
    {
        var verdict = LeakClassifier.Classify(
        [
            Udp("192.168.1.5", "192.168.1.1", 50000, 53), Udp("192.168.1.5", "192.168.1.1", 50000, 53),
            Tcp("192.168.1.5", "192.168.1.1", 50001, 53),
            Udp("fe80::5", "fe80::1", 50002, 53),
            Udp("192.168.1.1", "192.168.1.5", 53, 50000),
            Udp("192.168.1.5", "192.168.1.1", 50003, 5353),
            Tcp("192.168.1.5", "192.168.1.1", 50004, 445)
        ], Context(), _ => null);
        Assert.Equal(3, verdict.Suspicious.Count);
        Assert.Equal(new SuspiciousFlow("UDP", "192.168.1.1", 53, null, null, 2), verdict.Suspicious[0]);
        Assert.Equal(new SuspiciousFlow("TCP", "192.168.1.1", 53, null, null, 1), verdict.Suspicious[1]);
        Assert.Equal(new SuspiciousFlow("UDP", "fe80::1", 53, null, null, 1), verdict.Suspicious[2]);
        Assert.Equal(3, verdict.Allowed);
        Assert.Equal(1, LeakClassifier.ExitCode(verdict, false));

        var withNode = new LeakContext(new HashSet<IPAddress> { Local, IPAddress.Parse("2409:8a00::5") },
            new HashSet<IPAddress> { NodeIp, IPAddress.Parse("192.168.1.52") }, null, false, []);
        var toNode = LeakClassifier.Classify([Udp("192.168.1.5", "192.168.1.52", 50005, 53)], withNode, _ => null);
        Assert.Empty(toNode.Suspicious);
    }

    [Fact]
    public void LanDnsQueryIsNotFlaggedInAppsMode()
    {
        var verdict = LeakClassifier.Classify(
        [
            Udp("192.168.1.5", "192.168.1.1", 50000, 53), Udp("192.168.1.5", "192.168.1.1", 50000, 53),
            Tcp("192.168.1.5", "192.168.1.1", 50001, 53),
            Udp("fe80::5", "fe80::1", 50002, 53),
            Udp("192.168.1.1", "192.168.1.5", 53, 50000),
            Udp("192.168.1.5", "192.168.1.1", 50003, 5353),
            Tcp("192.168.1.5", "192.168.1.1", 50004, 445)
        ], Context(null, true, "C:\\Apps\\chat.exe"), _ => null);
        Assert.Empty(verdict.Suspicious);
    }

    [Fact]
    public void SummaryExplainsLanDnsFlow()
    {
        using var dir = new TempDirectory();
        var lanVerdict = new LeakVerdict(1, 0, 0, 0, [new SuspiciousFlow("UDP", "192.168.1.1", 53, null, null, 1)]);
        var lanResult = new LeakCheckResult(1, null, lanVerdict);
        var global = Options(dir.Path);
        var writer = new StringWriter();
        LeakReportFormatter.WriteSummary(writer, global, lanResult, dir.Path);
        var text = writer.ToString();
        Assert.Contains(DnsHint, text);
        Assert.True(text.IndexOf(DnsHint, StringComparison.Ordinal) < text.IndexOf("结论:", StringComparison.Ordinal));

        var publicVerdict = new LeakVerdict(1, 0, 0, 0, [new SuspiciousFlow("UDP", Google, 19302, null, null, 1)]);
        var publicWriter = new StringWriter();
        LeakReportFormatter.WriteSummary(publicWriter, global, new LeakCheckResult(1, null, publicVerdict), dir.Path);
        Assert.DoesNotContain(DnsHint, publicWriter.ToString());

        var apps = global with { AppsMode = true, Apps = ["C:\\Apps\\chat.exe"] };
        var appsWriter = new StringWriter();
        LeakReportFormatter.WriteSummary(appsWriter, apps, lanResult, dir.Path);
        Assert.DoesNotContain(DnsHint, appsWriter.ToString());
    }

    [Fact]
    public void LocalAddressesNeverAppearInVerdict()
    {
        var verdict = LeakClassifier.Classify(
        [
            Tcp(Google, "192.168.1.5", 443, 50100),
            Udp("192.168.1.5", "192.168.1.5", 1, 2),
            new CapturedPacket(1, IPAddress.Parse("2409:8a00::5"), IPAddress.Parse("2409:8a00::5"), "TCP", 1, 2),
            new CapturedPacket(1, IPAddress.Parse("2409:8a00::5"), IPAddress.Parse("2606:4700::1111"), "TCP", 1, 443)
        ], Context(), _ => null);
        var json = JsonSerializer.Serialize(verdict);
        Assert.DoesNotContain("192.168.1.5", json);
        Assert.DoesNotContain("2409:8a00", json);
        Assert.Equal(1, verdict.Suspicious.Count);
    }

    [Fact]
    public void AppsModeMarksListedAndUnlisted()
    {
        var context = Context(null, true, "C:\\Apps\\Chat\\chat.exe");
        var owners = new Dictionary<int, string?>
        {
            [1] = "c:\\apps\\chat\\CHAT.EXE", [2] = "C:\\Apps\\Chat\\helper\\child.exe",
            [3] = "C:\\Other\\browser.exe", [4] = null
        };
        var verdict = LeakClassifier.Classify(
            owners.Keys.Select(port => Tcp("192.168.1.5", "8.8.8.8", port, 443)), context, packet => owners[packet.SourcePort]);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[1]).Listed);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[2]).Listed);
        Assert.Equal(false, verdict.Suspicious.Single(flow => flow.Process == owners[3]).Listed);
        Assert.Null(verdict.Suspicious.Single(flow => flow.Process is null).Listed);
    }

    private const string DiscordExe = @"C:\Users\a\AppData\Local\Discord\app-1.0.9\Discord.exe";
    private const string DiscordPattern = @"(?i)^C:\\Users\\a\\AppData\\Local\\Discord\\.+\.exe$";
    private const string DiscordUpdate = @"C:\Users\a\AppData\Local\Discord\Update.exe";

    private static LeakVerdict ClassifyOwners(LeakContext context, Dictionary<int, string?> owners) =>
        LeakClassifier.Classify(owners.Keys.Select(port => Tcp("192.168.1.5", "8.8.8.8", port, 443)), context,
            packet => owners[packet.SourcePort]);

    [Fact]
    public void AppsModeMatchesScopePatterns()
    {
        var context = Context(null, true, DiscordExe) with { AppPatterns = [DiscordPattern] };
        var owners = new Dictionary<int, string?>
        {
            [1] = DiscordUpdate, [2] = @"C:\Users\a\AppData\Local\discord\APP-1.0.10\Discord.exe",
            [3] = @"C:\Other\x.exe", [4] = null
        };
        var verdict = ClassifyOwners(context, owners);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[1]).Listed);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[2]).Listed);
        Assert.Equal(false, verdict.Suspicious.Single(flow => flow.Process == owners[3]).Listed);
        Assert.Null(verdict.Suspicious.Single(flow => flow.Process is null).Listed);
    }

    [Fact]
    public void ScopeSiblingLeakFailsExitCode()
    {
        var context = Context(null, true, DiscordExe) with { AppPatterns = [DiscordPattern] };
        var verdict = ClassifyOwners(context, new Dictionary<int, string?> { [1] = DiscordUpdate });
        Assert.Equal(1, LeakClassifier.ExitCode(verdict, true));
    }

    [Fact]
    public void InvalidPatternIsIgnored()
    {
        var context = Context(null, true, DiscordExe) with { AppPatterns = [@"(?i)^C:\\[", DiscordPattern] };
        var owners = new Dictionary<int, string?> { [1] = DiscordUpdate, [2] = @"C:\Other\x.exe" };
        var verdict = ClassifyOwners(context, owners);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[1]).Listed);
        Assert.Equal(false, verdict.Suspicious.Single(flow => flow.Process == owners[2]).Listed);
    }

    [Fact]
    public void NullPatternsKeepOldBehavior()
    {
        var context = Context(null, true, "C:\\Apps\\Chat\\chat.exe", DiscordExe);
        Assert.Null(context.AppPatterns);
        var owners = new Dictionary<int, string?>
        {
            [1] = "c:\\apps\\chat\\CHAT.EXE", [2] = "C:\\Apps\\Chat\\helper\\child.exe",
            [3] = "C:\\Other\\browser.exe", [4] = null, [5] = DiscordUpdate
        };
        var verdict = ClassifyOwners(context, owners);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[1]).Listed);
        Assert.Equal(true, verdict.Suspicious.Single(flow => flow.Process == owners[2]).Listed);
        Assert.Equal(false, verdict.Suspicious.Single(flow => flow.Process == owners[3]).Listed);
        Assert.Null(verdict.Suspicious.Single(flow => flow.Process is null).Listed);
        Assert.Equal(false, verdict.Suspicious.Single(flow => flow.Process == owners[5]).Listed);
    }

    [Fact]
    public async Task StopsPktmonEvenWhenConversionFails()
    {
        using var dir = new TempDirectory();
        var runner = new FakeRunner { FailOn = "etl2pcap" };
        var result = await Capture(runner).RunAsync(Options(dir.Path), CancellationToken.None);
        Assert.Equal(2, result.ExitCode);
        Assert.NotNull(result.Reason);
        Assert.Equal(1, runner.Count("stop"));
        Assert.Equal(["filter", "start", "stop", "etl2pcap"], runner.Verbs);

        var startFails = new FakeRunner { FailOn = "start" };
        Assert.Equal(2, (await Capture(startFails).RunAsync(Options(dir.Path), CancellationToken.None)).ExitCode);
        Assert.Equal(0, startFails.Count("stop"));
        Assert.Contains("--comp", runner.Calls.Single(call => call.ArgumentList[0] == "start").ArgumentList);
    }

    [Fact]
    public async Task ExitCodeReflectsVerdict()
    {
        using var dir = new TempDirectory();
        var clean = new FakeRunner { Pcap = Pcap(PcapBuilder.EthernetV4("192.168.1.5", "13.237.1.2", 6, 1, 443)) };
        Assert.Equal(0, (await Capture(clean).RunAsync(Options(dir.Path), CancellationToken.None)).ExitCode);
        var leak = new FakeRunner { Pcap = Pcap(PcapBuilder.EthernetV4("192.168.1.5", Google, 17, 1, 19302)) };
        Assert.Equal(1, (await Capture(leak).RunAsync(Options(dir.Path), CancellationToken.None)).ExitCode);
        var apps = Options(dir.Path) with { AppsMode = true, Apps = ["C:\\Apps\\chat.exe"] };
        var unlisted = new FakeRunner { Pcap = leak.Pcap };
        var table = new FakeTcp([new TcpEntry(5, Local, 1, IPAddress.Parse(Google), 19302, 9, "C:\\Other\\x.exe")]);
        var udp = new FakeUdp([new UdpEntry(Local, 1, 9, "C:\\Other\\x.exe")]);
        Assert.Equal(0, (await new LeakCapture(unlisted, table, udp, () => new HashSet<IPAddress> { Local }, NoDelay)
            .RunAsync(apps, CancellationToken.None)).ExitCode);
        var unknown = await Capture(new FakeRunner { Pcap = leak.Pcap }).RunAsync(apps, CancellationToken.None);
        Assert.Equal(1, unknown.ExitCode);
        var noNode = Options(dir.Path) with { Node = null };
        var missing = await Capture(clean).RunAsync(noNode, CancellationToken.None);
        Assert.Equal(2, missing.ExitCode);
        Assert.Equal("未找到隧道内核的连接，请先连接，或用 --node 指定节点地址", missing.Reason);
    }

    [Fact]
    public async Task ProcessesRunHidden()
    {
        using var dir = new TempDirectory();
        var runner = new FakeRunner();
        await Capture(runner).RunAsync(Options(dir.Path), CancellationToken.None);
        Assert.Equal(4, runner.Calls.Count);
        Assert.All(runner.Calls, info =>
        {
            Assert.True(info.CreateNoWindow);
            Assert.False(info.UseShellExecute);
            Assert.Equal(ProcessWindowStyle.Hidden, info.WindowStyle);
            Assert.EndsWith("pktmon.exe", info.FileName, StringComparison.OrdinalIgnoreCase);
        });
        Assert.Empty(Directory.GetFiles(dir.Path)); // 默认检测后删除抓包文件
    }

    private static Task NoDelay(TimeSpan span, CancellationToken token) => Task.CompletedTask;
    private static byte[] Pcap(params byte[][] frames) =>
        PcapBuilder.File(new[] { PcapBuilder.Shb(), PcapBuilder.Idb(1) }.Concat(frames.Select(f => PcapBuilder.Epb(f))).ToArray());
    private static LeakCheckOptions Options(string dir) => new(1, "13.237.1.2", dir, false, false, [], null);
    private static LeakCapture Capture(FakeRunner runner) =>
        new(runner, new FakeTcp([]), new FakeUdp([]), () => new HashSet<IPAddress> { Local }, NoDelay);

    private sealed class FakeTcp(IReadOnlyList<TcpEntry> rows) : ITcpTable
    {
        public IReadOnlyList<TcpEntry> Snapshot() => rows;
        public bool Reset(TcpEntry entry) => false;
    }

    private sealed class FakeUdp(IReadOnlyList<UdpEntry> rows) : IUdpTable
    {
        public IReadOnlyList<UdpEntry> Snapshot() => rows;
    }

    private sealed class FakeRunner : ICommandRunner
    {
        public string? FailOn { get; init; }
        public byte[] Pcap { get; init; } = LeakCaptureTests.Pcap();
        public List<ProcessStartInfo> Calls { get; } = [];
        public List<string> Verbs => Calls.Select(call => call.ArgumentList[0]).ToList();
        public int Count(string verb) => Verbs.Count(value => value == verb);

        public Task<CommandResult> RunAsync(ProcessStartInfo startInfo, CancellationToken cancellationToken = default)
        {
            Calls.Add(startInfo);
            var verb = startInfo.ArgumentList[0];
            if (verb == FailOn) return Task.FromResult(new CommandResult(1, ""));
            if (verb == "etl2pcap")
                File.WriteAllBytes(startInfo.ArgumentList[startInfo.ArgumentList.IndexOf("--out") + 1], Pcap);
            if (verb == "start")
                File.WriteAllText(startInfo.ArgumentList[startInfo.ArgumentList.IndexOf("--file-name") + 1], "etl");
            return Task.FromResult(new CommandResult(0, ""));
        }
    }
}
