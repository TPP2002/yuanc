"""验收脚本:另一个 VPN 接管了全部网络时,连接前点名拒绝、连着时提示点名(WINCLIENT-VPN-CONFLICT-1206)。
用法:python <本文件> write-tests|tests|shape|scope"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROBE = "winclient/WinClient.Core/Network/VpnConflictProbe.cs"
CONTROLLER = "winclient/WinClient.Core/Client/ClientController.cs"
RUNTIME = "winclient/WinClient.Core/Client/ClientRuntime.cs"
PROBE_TESTS = "winclient/WinClient.Tests/VpnConflictProbeTests.cs"
CONTROLLER_TESTS = "winclient/WinClient.Tests/ControllerTests.cs"
PROBE_TESTS_SOURCE = "docs/plans/checks/yc_vpn_conflict_1206_probe_tests.txt"
CONTROLLER_TESTS_SOURCE = "docs/plans/checks/yc_vpn_conflict_1206_controller_tests.txt"
CONTROLLER_TESTS_ANCHOR = "    private static async Task CompleteUnverifiableRound(ClientController controller, Timers timers, TimeSpan firstWait)"
ALLOWED = {PROBE, CONTROLLER, RUNTIME, PROBE_TESTS, CONTROLLER_TESTS}

# 新文件 VpnConflictProbe.cs 的全部代码行(注释行与空行不算)。
PROBE_TEXT = r'''using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using WinClient.Core.Firewall;
namespace WinClient.Core.Network;
public sealed record RouteAdapter(byte PrefixLength, byte FirstOctet, int InterfaceIndex, int Type, bool Up, string Alias, string Description);
public sealed record VpnConflict(string Alias, string Description)
{
public bool IsTailscale => Alias.Contains("Tailscale", StringComparison.OrdinalIgnoreCase)
|| Description.Contains("Tailscale", StringComparison.OrdinalIgnoreCase);
}
public interface IVpnConflictProbe
{
VpnConflict? Find();
}
public sealed class SystemVpnConflictProbe : IVpnConflictProbe
{
public VpnConflict? Find() => VpnConflictProbe.Pick(VpnConflictProbe.ReadSystem());
}
public static class VpnConflictProbe
{
public const int PropVirtual = 53;
private const ushort AfInet = 2;
public static VpnConflict? Pick(IEnumerable<RouteAdapter> routes)
{
foreach (var adapter in routes.Where(Suspect).GroupBy(route => route.InterfaceIndex).OrderBy(group => group.Key))
{
var whole = adapter.Any(route => route.PrefixLength == 0);
var halves = adapter.Any(route => route.PrefixLength == 1 && route.FirstOctet == 0)
&& adapter.Any(route => route.PrefixLength == 1 && route.FirstOctet == 128);
if (whole || halves) return new(adapter.First().Alias, adapter.First().Description);
}
return null;
}
private static bool Suspect(RouteAdapter route) => route.Up
&& !string.Equals(route.Alias, KillSwitchPlanner.TunAlias, StringComparison.OrdinalIgnoreCase)
&& (route.Type == PropVirtual || route.Description.Contains("TAP-Win", StringComparison.OrdinalIgnoreCase));
public static IReadOnlyList<RouteAdapter> ReadSystem()
{
if (!OperatingSystem.IsWindows()) return [];
var adapters = new Dictionary<int, NetworkInterface>();
try
{
foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
{
try { adapters[nic.GetIPProperties().GetIPv4Properties().Index] = nic; }
catch (Exception) { }
}
}
catch (Exception) { return []; }
IntPtr table = IntPtr.Zero;
try
{
if (GetIpForwardTable2(AfInet, out table) != 0 || table == IntPtr.Zero) return [];
var count = Marshal.ReadInt32(table);
var offset = Marshal.OffsetOf<ForwardTable>(nameof(ForwardTable.First)).ToInt32();
var size = Marshal.SizeOf<ForwardRow>();
var result = new List<RouteAdapter>();
for (var i = 0; i < count; i++)
{
var row = Marshal.PtrToStructure<ForwardRow>(IntPtr.Add(table, checked(offset + i * size)));
if (row.DestinationPrefix.Address.Family != AfInet || row.DestinationPrefix.Length > 1) continue;
if (!adapters.TryGetValue(checked((int)row.InterfaceIndex), out var nic)) continue;
result.Add(new(row.DestinationPrefix.Length, (byte)(row.DestinationPrefix.Address.Ipv4 & 0xFF), checked((int)row.InterfaceIndex),
(int)nic.NetworkInterfaceType, nic.OperationalStatus == OperationalStatus.Up, nic.Name, nic.Description));
}
return result;
}
catch (Exception) { return []; }
finally { if (table != IntPtr.Zero) FreeMibTable(table); }
}
[DllImport("iphlpapi.dll", ExactSpelling = true)]
private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
[DllImport("iphlpapi.dll", ExactSpelling = true)]
private static extern void FreeMibTable(IntPtr table);
[StructLayout(LayoutKind.Explicit, Size = 28)]
private struct SocketAddress
{
[FieldOffset(0)] public ushort Family;
[FieldOffset(4)] public uint Ipv4;
}
[StructLayout(LayoutKind.Sequential)]
private struct AddressPrefix
{
public SocketAddress Address;
public byte Length;
}
[StructLayout(LayoutKind.Sequential)]
private struct ForwardRow
{
public ulong InterfaceLuid;
public uint InterfaceIndex;
public AddressPrefix DestinationPrefix;
public SocketAddress NextHop;
public byte SitePrefixLength;
public uint ValidLifetime, PreferredLifetime, Metric, Protocol;
public byte Loopback, AutoconfigureAddress, Publish, Immortal;
public uint Age, Origin;
}
[StructLayout(LayoutKind.Sequential)]
private struct ForwardTable
{
public uint Count;
public ForwardRow First;
}
}'''

REFUSAL_TAILSCALE = "Tailscale 开着出口节点，会和本软件互相拦住，连不上澳洲出口，已拒绝连接。请点任务栏右下角的 Tailscale 图标，在「Exit node」里选「None」，再点「连接」。"
REFUSAL_OTHER_HEAD = "另一个 VPN（网卡「"
REFUSAL_OTHER_TAIL = "」）正在接管全部网络，会和本软件互相拦住，连不上澳洲出口，已拒绝连接。请先在那个软件里断开或关掉全局模式，再点「连接」。"
HINT_TAILSCALE = "连不到澳洲出口：Tailscale 开着出口节点，和本软件互相拦住了，现在可能上不了网。请点任务栏右下角的 Tailscale 图标，在「Exit node」里选「None」，关掉后会自己恢复；也可以点「断开」恢复原来的网络。"
HINT_OTHER_HEAD = "连不到澳洲出口：另一个 VPN（网卡「"
HINT_OTHER_TAIL = "」）正在接管全部网络，和本软件互相拦住了，现在可能上不了网。请在那个软件里断开或关掉全局模式，关掉后会自己恢复；也可以点「断开」恢复原来的网络。"

# ClientController.cs 的改动:每项是 (名字, 旧的连续代码行, 新的连续代码行, 旧代码行在改动前出现的次数)。
# 「旧的」只有一行且新的以它开头或结尾的,就是在它后面或前面加行。
CONTROLLER_EDITS = [
    (
        "a) 两个构造函数的最后一个参数",
        ["IAddressChangeSource? addressChanges = null, ITunnelHealthProbe? tunnelHealth = null, ChildProgramGuard? children = null)"],
        ["IAddressChangeSource? addressChanges = null, ITunnelHealthProbe? tunnelHealth = null, ChildProgramGuard? children = null,",
         "IVpnConflictProbe? vpnConflicts = null)"],
        2,
    ),
    (
        "b) 第一个构造函数转给第二个构造函数",
        ["addressChanges: addressChanges, tunnelHealth: tunnelHealth, children: children) { }"],
        ["addressChanges: addressChanges, tunnelHealth: tunnelHealth, children: children, vpnConflicts: vpnConflicts) { }"],
        1,
    ),
    (
        "c) 字段",
        ["private readonly ITunnelHealthProbe? tunnelHealth;"],
        ["private readonly ITunnelHealthProbe? tunnelHealth;",
         "private readonly IVpnConflictProbe? vpnConflicts;",
         "private string? conflictHint;"],
        1,
    ),
    (
        "d) 构造函数里保存",
        ["this.tunnelHealth = tunnelHealth;"],
        ["this.tunnelHealth = tunnelHealth;",
         "this.vpnConflicts = vpnConflicts;"],
        1,
    ),
    (
        "e) 两句提示",
        ['internal const string AuthUnverifiableHint = "连不到澳洲出口，现在可能上不了网。可以点「断开」恢复原来的网络，或联系管理员。";'],
        ['internal const string AuthUnverifiableHint = "连不到澳洲出口，现在可能上不了网。可以点「断开」恢复原来的网络，或联系管理员。";',
         "internal static string VpnConflictRefusal(VpnConflict conflict) => conflict.IsTailscale",
         '? "' + REFUSAL_TAILSCALE + '"',
         ': "' + REFUSAL_OTHER_HEAD + '" + conflict.Alias + "' + REFUSAL_OTHER_TAIL + '";',
         "internal static string VpnConflictHint(VpnConflict conflict) => conflict.IsTailscale",
         '? "' + HINT_TAILSCALE + '"',
         ': "' + HINT_OTHER_HEAD + '" + conflict.Alias + "' + HINT_OTHER_TAIL + '";'],
        1,
    ),
    (
        "f) 连接前查别的 VPN",
        ['if (fromUser && ShouldWarnBrowsers("连接", checkApplied: false))'],
        ["if (vpnConflicts is not null && !protection && !firewall.HasPendingState)",
         "{",
         "VpnConflict? conflict = null;",
         "try { conflict = vpnConflicts.Find(); }",
         'catch (Exception ex) when (IsOperational(ex)) { WriteJournal("连接前没查成别的 VPN：" + ConnectJournal.Describe(ex)); }',
         "if (conflict is not null)",
         "{",
         "message = VpnConflictRefusal(conflict);",
         'WriteJournal("连接未开始：另一个 VPN 接管了全部网络（网卡 " + conflict.Alias + "）");',
         "return;",
         "}",
         "}",
         'if (fromUser && ShouldWarnBrowsers("连接", checkApplied: false))'],
        1,
    ),
    (
        "g) 出口核验通过时撤下提示",
        ["if (message == PairingUnverifiableHint || message == AuthUnverifiableHint)",
         'message = string.IsNullOrEmpty(messageBeforeUnverifiableHint) ? "虚拟网卡已就绪。" : messageBeforeUnverifiableHint;',
         "messageBeforeUnverifiableHint = null;"],
        ["if (ShowingUnverifiableHint)",
         'message = string.IsNullOrEmpty(messageBeforeUnverifiableHint) ? "虚拟网卡已就绪。" : messageBeforeUnverifiableHint;',
         "messageBeforeUnverifiableHint = null;",
         "conflictHint = null;"],
        1,
    ),
    (
        "h) 出口核验不了时挂提示",
        ["if (unverifiableRounds >= UnverifiableHintRounds && machine.State == ConnectionState.Connected &&",
         "message != PairingUnverifiableHint && message != AuthUnverifiableHint)",
         "{",
         "messageBeforeUnverifiableHint = message;",
         "message = sessionSource is PairingSessionSource ? PairingUnverifiableHint : AuthUnverifiableHint;",
         "}"],
        ["if (unverifiableRounds >= UnverifiableHintRounds && machine.State == ConnectionState.Connected)",
         "{",
         "if (!ShowingUnverifiableHint) messageBeforeUnverifiableHint = message;",
         "message = UnverifiableHint();",
         "}"],
        1,
    ),
    (
        "i) 两个新成员",
        ["private async Task CheckEnvironmentAsync(ExitProbeResult? exit)"],
        ["private bool ShowingUnverifiableHint => message == PairingUnverifiableHint || message == AuthUnverifiableHint",
         "|| (conflictHint is not null && message == conflictHint);",
         "private string UnverifiableHint()",
         "{",
         "VpnConflict? conflict = null;",
         "try { conflict = vpnConflicts?.Find(); }",
         "catch (Exception ex) when (IsOperational(ex)) { }",
         "if (conflict is null) return sessionSource is PairingSessionSource ? PairingUnverifiableHint : AuthUnverifiableHint;",
         'WriteJournal("出口核验：另一个 VPN 接管了全部网络（网卡 " + conflict.Alias + "）");',
         "return conflictHint = VpnConflictHint(conflict);",
         "}",
         "private async Task CheckEnvironmentAsync(ExitProbeResult? exit)"],
        1,
    ),
]

RUNTIME_EDITS = [
    (
        "ClientRuntime 装上检查",
        ["browserProbe: new SystemBrowserProcessProbe(),"],
        ["browserProbe: new SystemBrowserProcessProbe(),",
         "vpnConflicts: new SystemVpnConflictProbe(),"],
        1,
    ),
]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True).stdout


def base_ref() -> str:
    try:
        return git("merge-base", "HEAD", "origin/main").strip()
    except subprocess.CalledProcessError:
        return "origin/main"


def code_lines(text: str) -> list[str]:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        out.append(line)
    return out


def find_all(lines: list[str], seq: list[str]) -> list[int]:
    hits, i = [], 0
    while i <= len(lines) - len(seq):
        if lines[i : i + len(seq)] == seq:
            hits.append(i)
            i += len(seq)
        else:
            i += 1
    return hits


def apply_edits(lines: list[str], edits) -> list[str]:
    for name, old, new, count in edits:
        hits = find_all(lines, old)
        if len(hits) != count:
            raise SystemExit(f"改动前的样子和契约对不上:{name} 的旧代码应出现 {count} 次,实际 {len(hits)} 次")
        for start in reversed(hits):
            lines = lines[:start] + new + lines[start + len(old) :]
    return lines


def compare(name: str, want: list[str], have: list[str]) -> bool:
    for n, (w, h) in enumerate(zip(want, have, strict=False), 1):
        if w != h:
            print(f"SHAPE 不通过:{name} 第 {n} 个代码行应为\n  {w}\n现在是\n  {h}")
            return False
    if len(want) != len(have):
        print(f"SHAPE 不通过:{name} 代码行数应为 {len(want)},现在是 {len(have)}")
        if len(have) > len(want):
            print(f"  多出来的第一行是:{have[len(want)]}")
        else:
            print(f"  缺的第一行是:{want[len(have)]}")
        return False
    return True


def read(path: str) -> str:
    target = ROOT / path
    return target.read_text(encoding="utf-8-sig") if target.exists() else ""


def shape() -> int:
    ok = compare(PROBE, code_lines(PROBE_TEXT), code_lines(read(PROBE)))
    base = base_ref()
    ok = compare(CONTROLLER, apply_edits(code_lines(git("show", f"{base}:{CONTROLLER}")), CONTROLLER_EDITS),
                 code_lines(read(CONTROLLER))) and ok
    ok = compare(RUNTIME, apply_edits(code_lines(git("show", f"{base}:{RUNTIME}")), RUNTIME_EDITS),
                 code_lines(read(RUNTIME))) and ok
    if ok:
        print("SHAPE 通过")
    return 0 if ok else 1


def normalized(text: str) -> list[str]:
    return [line.rstrip() for line in text.splitlines()]


def expected_controller_tests() -> list[str]:
    base = normalized(git("show", f"{base_ref()}:{CONTROLLER_TESTS}"))
    if base.count(CONTROLLER_TESTS_ANCHOR) != 1:
        raise SystemExit("改动前的样子和契约对不上:ControllerTests.cs 里找不到 CompleteUnverifiableRound 那一行")
    i = base.index(CONTROLLER_TESTS_ANCHOR)
    return base[:i] + normalized(read(CONTROLLER_TESTS_SOURCE)) + base[i:]


def tests() -> int:
    ok = True
    if normalized(read(PROBE_TESTS)) != normalized(read(PROBE_TESTS_SOURCE)) or not (ROOT / PROBE_TESTS).exists():
        print(f"TESTS 不通过:{PROBE_TESTS} 和正本 {PROBE_TESTS_SOURCE} 不一样")
        ok = False
    if normalized(read(CONTROLLER_TESTS)) != expected_controller_tests():
        print(f"TESTS 不通过:{CONTROLLER_TESTS} 应当是改动前的文件在 CompleteUnverifiableRound 之前原样插入 {CONTROLLER_TESTS_SOURCE}")
        ok = False
    if ok:
        print("TESTS 通过")
    return 0 if ok else 1


def write_tests() -> int:
    # 仓里一律 LF、无 BOM;按字节写,不让 Windows 的文本模式改换行。
    (ROOT / PROBE_TESTS).write_bytes(("\n".join(normalized(read(PROBE_TESTS_SOURCE))) + "\n").encode("utf-8"))
    (ROOT / CONTROLLER_TESTS).write_bytes(("\n".join(expected_controller_tests()) + "\n").encode("utf-8"))
    print(f"已写出 {PROBE_TESTS} 与 {CONTROLLER_TESTS}")
    return 0


def changed() -> set[str]:
    names = set(git("-c", "core.quotepath=false", "diff", "--name-only", base_ref()).split("\n"))
    names |= set(git("-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard").split("\n"))
    return {n.strip() for n in names if n.strip()}


def scope() -> int:
    extra = sorted(changed() - ALLOWED)
    if extra:
        print("SCOPE 不通过:相对主干改动了契约以外的文件:")
        for name in extra:
            print("  " + name)
        return 1
    print("SCOPE 通过")
    return 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    handlers = {"write-tests": write_tests, "tests": tests, "shape": shape, "scope": scope}
    if command not in handlers:
        print(__doc__)
        sys.exit(2)
    sys.exit(handlers[command]())
