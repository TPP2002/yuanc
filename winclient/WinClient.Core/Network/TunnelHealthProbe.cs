using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using WinClient.Core.Firewall;

namespace WinClient.Core.Network;

/// <summary>隧道网卡与隧道路由的健康探测。true 完好、false 坏了、null 读不出来。</summary>
public interface ITunnelHealthProbe
{
    bool? IsIntact();
}

/// <summary>一条 IPv4 路由:网卡序号与目的前缀(点分四段加前缀长度)。</summary>
public readonly record struct TunnelRoute(uint InterfaceIndex, string Prefix);

public static class TunnelHealth
{
    /// <summary>隧道要求的四条 IPv4 半区路由;只从路由守护的前缀里取,不另抄一份。</summary>
    public static readonly string[] RequiredPrefixes =
        RouteGuard.TunRoutes.Where(prefix => !prefix.Contains(':', StringComparison.Ordinal)).ToArray();

    /// <summary>没有在线的隧道网卡算坏了;四条路由每一条都要挂在同一个隧道网卡上才算完好。</summary>
    public static bool IsIntact(uint? tunnelIndex, IEnumerable<TunnelRoute> routes)
    {
        if (tunnelIndex is null) return false;
        var list = routes as IReadOnlyCollection<TunnelRoute> ?? routes.ToArray();
        return RequiredPrefixes.All(prefix => list.Any(route =>
            route.InterfaceIndex == tunnelIndex.Value && string.Equals(route.Prefix, prefix, StringComparison.Ordinal)));
    }
}

/// <summary>
/// 读 Windows 的网卡与 IPv4 路由表:网卡走 NetworkInterface,路由走 iphlpapi 的 GetIpForwardTable2,
/// 不起任何子进程。只读,不改网卡、路由与防火墙。
/// </summary>
public sealed class SystemTunnelHealthProbe : ITunnelHealthProbe
{
    private const int AfInet = 2;
    // MIB_IPFORWARD_TABLE2:偏移 0 是条数,偏移 8 起是行;行内 8 是网卡序号,16 起是目的地址,40 是前缀长度。
    private const int TableHeaderSize = 8;
    private const int RowSize = 104;
    private const int RowInterfaceOffset = 8;
    private const int RowDestinationOffset = 16;
    private const int RowPrefixLengthOffset = 40;

    [DllImport("iphlpapi.dll")]
    private static extern uint GetIpForwardTable2(int family, out IntPtr table);

    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(IntPtr memory);

    public bool? IsIntact()
    {
        try
        {
            var routes = ReadIpv4Routes();
            if (routes is null) return null;
            return TunnelHealth.IsIntact(TunnelIndex(), routes);
        }
        catch (Exception ex) when (ex is Win32Exception or NetworkInformationException or
            DllNotFoundException or EntryPointNotFoundException or InvalidOperationException or
            PlatformNotSupportedException)
        { return null; }
    }

    /// <summary>在线的隧道网卡序号;没有这样的网卡或取不到序号返回 null。</summary>
    private static uint? TunnelIndex()
    {
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!string.Equals(adapter.Name, KillSwitchPlanner.TunAlias, StringComparison.OrdinalIgnoreCase)) continue;
            if (adapter.OperationalStatus != OperationalStatus.Up) continue;
            return (uint?)adapter.GetIPProperties().GetIPv4Properties()?.Index;
        }
        return null;
    }

    /// <summary>读全部 IPv4 路由;返回码非 0 时返回 null。读完一定释放系统缓冲区。</summary>
    internal static IReadOnlyList<TunnelRoute>? ReadIpv4Routes()
    {
        var table = IntPtr.Zero;
        try
        {
            var result = GetIpForwardTable2(AfInet, out table);
            if (result != 0 || table == IntPtr.Zero) return null;
            var count = (uint)Marshal.ReadInt32(table);
            var routes = new List<TunnelRoute>();
            for (var i = 0u; i < count; i++)
            {
                var row = table + TableHeaderSize + (int)i * RowSize;
                var index = (uint)Marshal.ReadInt32(row + RowInterfaceOffset);
                // 目的地址是网络字节序,按字节顺序读出来就是点分四段。
                var address = $"{Marshal.ReadByte(row + RowDestinationOffset)}.{Marshal.ReadByte(row + RowDestinationOffset + 1)}" +
                    $".{Marshal.ReadByte(row + RowDestinationOffset + 2)}.{Marshal.ReadByte(row + RowDestinationOffset + 3)}";
                routes.Add(new(index, address + "/" + Marshal.ReadByte(row + RowPrefixLengthOffset)));
            }
            return routes;
        }
        finally { if (table != IntPtr.Zero) FreeMibTable(table); }
    }
}
