using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using WinClient.Core.Network;

namespace WinClient.Core.Diagnostics;

/// <summary>归类所需的上下文。LocalAddresses 只用于判断对端,绝不写进结果。</summary>
public sealed record LeakContext(IReadOnlySet<IPAddress> LocalAddresses, IReadOnlySet<IPAddress> NodeAddresses,
    IPEndPoint? Auth, bool AppsMode, IReadOnlyList<string> Apps)
{
    /// <summary>客户端连带范围匹配式(格式同 AppScope.Pattern,以 (?i) 开头的 RE2 写法);为 null 时只认所选程序本身与其目录。</summary>
    public IReadOnlyList<string>? AppPatterns { get; init; }
    public bool BypassMode { get; init; }
    public string? KernelPath { get; init; }
    /// <summary>连接内核所在的一层目录(%ProgramData%\YuanC\bin);设置里指定了内核路径时为 null。</summary>
    public string? KernelRoot { get; init; }
}

public sealed record SuspiciousFlow(string Protocol, string Remote, int RemotePort, string? Process, bool? Listed, int Count);

public sealed record LeakVerdict(int Total, int Tunnel, int Allowed, int Unparsed, IReadOnlyList<SuspiciousFlow> Suspicious)
{
    /// <summary>对方发来的公网非节点包数,不算可疑。</summary>
    public int Inbound { get; init; }
}

public static class LeakClassifier
{
    private const int DnsPort = 53;
    private static readonly byte[] TunnelV4 = [172, 19, 0, 0];
    private static readonly byte[] TunnelV6 = [0xFD, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    public static LeakVerdict Classify(IEnumerable<CapturedPacket> packets, LeakContext context, Func<CapturedPacket, string?> owner)
    {
        int total = 0, tunnel = 0, allowed = 0, unparsed = 0, inbound = 0;
        var flows = new Dictionary<(string, string, int, string?), int>();
        var order = new List<(string, string, int, string?)>();
        foreach (var packet in packets)
        {
            total++;
            if (packet.Source is null || packet.Destination is null) { unparsed++; continue; }
            // 源地址是隧道地址、帧却是从物理网卡发出去的,不算隧道内,照常往下判。
            if ((IsTunnel(packet.Source) || IsTunnel(packet.Destination)) && !LeftByPhysical(packet)) { tunnel++; continue; }
            var remote = FindLanDnsPeer(packet, context) ?? FindOutboundPeer(packet, context);
            if (remote is null)
            {
                // 对方发来的只计个数,不进可疑也不进放行。
                if (IsInbound(packet, context)) inbound++;
                else allowed++;
                continue;
            }
            var (address, port) = remote.Value;
            var key = (packet.Protocol, address.ToString(), port, owner(packet));
            if (flows.TryGetValue(key, out var count)) flows[key] = count + 1;
            else { flows[key] = 1; order.Add(key); }
        }
        var suspicious = order.Select(key => new SuspiciousFlow(key.Item1, key.Item2, key.Item3, key.Item4,
            Listed(key.Item4, context), flows[key])).OrderByDescending(flow => flow.Count).ToArray();
        return new(total, tunnel, allowed, unparsed, suspicious) { Inbound = inbound };
    }

    /// <summary>仅指定程序模式下的退出码口径:0 无可疑(或可疑流都在名单外),1 有可疑,由调用方在无法检测时自行用 2。</summary>
    public static int ExitCode(LeakVerdict verdict, bool appsMode) =>
        verdict.Suspicious.Any(flow => !appsMode || flow.Listed != false) ? 1 : 0;

    // 全部流量模式下,发往非公网、非本机、非节点对端 53 端口的 TCP / UDP 包记为域名查询可疑;只看目的端。
    private static (IPAddress, int)? FindLanDnsPeer(CapturedPacket packet, LeakContext context)
    {
        if (context.AppsMode) return null;
        var destination = packet.Destination!;
        if (context.LocalAddresses.Contains(destination)) return null;
        if (context.NodeAddresses.Contains(destination)) return null;
        if (PublicAddress.IsPublic(destination)) return null;
        if (packet.Protocol is not ("TCP" or "UDP")) return null;
        return packet.DestinationPort == DnsPort ? (destination, DnsPort) : null;
    }

    // 只看目的端;两端都是公网、都不在本机地址集里、又是发给本机网卡的包(本机原来的公网 IPv6),不算发出去的。
    private static (IPAddress, int)? FindOutboundPeer(CapturedPacket packet, LeakContext context)
    {
        var destination = packet.Destination!;
        if (context.LocalAddresses.Contains(destination)) return null;
        if (packet.ToThisPc && !context.LocalAddresses.Contains(packet.Source!) && PublicAddress.IsPublic(packet.Source!)) return null;
        return IsSuspicious(destination, packet.DestinationPort, packet, context) ? (destination, packet.DestinationPort) : null;
    }

    private static bool IsInbound(CapturedPacket packet, LeakContext context) =>
        !context.LocalAddresses.Contains(packet.Source!) && IsSuspicious(packet.Source!, packet.SourcePort, packet, context);

    private static bool IsSuspicious(IPAddress peer, int port, CapturedPacket packet, LeakContext context)
    {
        if (!PublicAddress.IsPublic(peer)) return false;
        if (context.NodeAddresses.Contains(peer)) return false;
        return !(context.Auth is { } auth && packet.Protocol == "TCP" && auth.Address.Equals(peer) && auth.Port == port);
    }

    private static bool? Listed(string? process, LeakContext context)
    {
        if (context.BypassMode)
        {
            if (process is null) return null;
            return !IsKernel(Normalize(process), context);
        }
        if (!context.AppsMode || process is null) return null;
        var path = Normalize(process);
        foreach (var app in context.Apps)
        {
            var listed = Normalize(app);
            if (string.Equals(path, listed, StringComparison.OrdinalIgnoreCase)) return true;
            var slash = listed.LastIndexOf('\\');
            if (slash > 0 && path.StartsWith(listed[..(slash + 1)], StringComparison.OrdinalIgnoreCase)) return true;
        }
        return context.AppPatterns is { } patterns && patterns.Any(pattern => MatchesPattern(pattern, path));
    }

    /// <summary>
    /// 直连模式下的连接内核判定:设置里指定了内核路径时只认那一个;否则认 KernelRoot 本身或它下面恰好一层版本目录里的 sing-box.exe;
    /// 两者都没有时退回按文件名认。规范化后的路径不分大小写比较。
    /// </summary>
    private static bool IsKernel(string path, LeakContext context)
    {
        const string KernelExe = "sing-box.exe";
        if (context.KernelPath is { } configured)
            return string.Equals(path, Normalize(configured), StringComparison.OrdinalIgnoreCase);
        if (context.KernelRoot is not { } root)
            return string.Equals(path.Split('\\').Last(), KernelExe, StringComparison.OrdinalIgnoreCase);
        var directory = Normalize(root).TrimEnd('\\');
        if (string.Equals(path, directory + "\\" + KernelExe, StringComparison.OrdinalIgnoreCase)) return true;
        var prefix = directory + "\\";
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        var rest = path[prefix.Length..].Split('\\');
        // 恰好一层目录名(不能为空、不能含反斜杠)下面才是 sing-box.exe。
        return rest.Length == 2 && rest[0].Length > 0 && string.Equals(rest[1], KernelExe, StringComparison.OrdinalIgnoreCase);
    }

    // 匹配式编译失败或匹配超时都当作不匹配,不抛出。
    private static bool MatchesPattern(string pattern, string path)
    {
        const string CaseFlag = "(?i)";
        try
        {
            var body = pattern.StartsWith(CaseFlag, StringComparison.Ordinal) ? pattern[CaseFlag.Length..] : pattern;
            var regex = new Regex(body, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
            return regex.IsMatch(path);
        }
        catch (Exception ex) when (ex is ArgumentException or RegexMatchTimeoutException) { return false; }
    }

    private static string Normalize(string path) => path.Replace('/', '\\');

    // 源端在隧道网段、帧却从物理网卡发出、目的端不在隧道网段:这种包按下面的规则判,不算隧道内。
    private static bool LeftByPhysical(CapturedPacket packet) =>
        packet.FromThisPc && IsTunnel(packet.Source!) && !IsTunnel(packet.Destination!);

    private static bool IsTunnel(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return bytes[0] == TunnelV4[0] && bytes[1] == TunnelV4[1] && bytes[2] == 0 && bytes[3] <= 3;
        if (address.AddressFamily != AddressFamily.InterNetworkV6) return false;
        for (var i = 0; i < 14; i++) if (bytes[i] != TunnelV6[i]) return false;
        return bytes[14] == 0 && bytes[15] <= 3;
    }
}
