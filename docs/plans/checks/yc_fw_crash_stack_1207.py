"""验收脚本:防火墙服务没在运行时,连接内核的虚拟网卡改用 gvisor 栈(WINCLIENT-FW-CRASH-TUN-STACK-1207)。
用法:python <本文件> write-tests|tests|shape|scope"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
STACK = "winclient/WinClient.Core/Client/KernelStack.cs"
TRANSPORT = "winclient/WinClient.Core/Client/TunnelTransport.cs"
RUNTIME = "winclient/WinClient.Core/Client/ClientRuntime.cs"
TESTS_FILE = "winclient/WinClient.Tests/DiagnosticsChannelTests.cs"
TESTS_SOURCE = "docs/plans/checks/yc_fw_crash_stack_1207_tests.txt"
TESTS_ANCHOR = "    private static JsonElement TransportConfiguration() => JsonSerializer.SerializeToElement(new"
ALLOWED = {STACK, TRANSPORT, RUNTIME, TESTS_FILE}

# 新文件 KernelStack.cs 的全部代码行(注释行与空行不算)。
STACK_TEXT = r'''using System.Runtime.InteropServices;
namespace WinClient.Core.Client;
public static class KernelStack
{
public const string SystemStack = "system";
public const string UserSpaceStack = "gvisor";
private const uint ScManagerConnect = 0x0001;
private const uint ServiceQueryStatus = 0x0004;
private const uint ServiceRunning = 4;
public static string Pick(bool firewallServiceRunning) => firewallServiceRunning ? SystemStack : UserSpaceStack;
public static bool FirewallServiceRunning()
{
if (!OperatingSystem.IsWindows()) return true;
IntPtr manager = IntPtr.Zero;
IntPtr service = IntPtr.Zero;
try
{
manager = OpenSCManagerW(null, null, ScManagerConnect);
if (manager == IntPtr.Zero) return false;
service = OpenServiceW(manager, "MpsSvc", ServiceQueryStatus);
if (service == IntPtr.Zero) return false;
if (!QueryServiceStatus(service, out var status)) return false;
return status.CurrentState == ServiceRunning;
}
catch (Exception) { return false; }
finally
{
if (service != IntPtr.Zero) CloseServiceHandle(service);
if (manager != IntPtr.Zero) CloseServiceHandle(manager);
}
}
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint access);
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
private static extern IntPtr OpenServiceW(IntPtr manager, string serviceName, uint access);
[DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
[return: MarshalAs(UnmanagedType.Bool)]
private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
[DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
[return: MarshalAs(UnmanagedType.Bool)]
private static extern bool CloseServiceHandle(IntPtr handle);
[StructLayout(LayoutKind.Sequential)]
private struct ServiceStatus
{
public uint ServiceType;
public uint CurrentState;
public uint ControlsAccepted;
public uint Win32ExitCode;
public uint ServiceSpecificExitCode;
public uint CheckPoint;
public uint WaitHint;
}
}'''

# 每项是 (名字, 旧的连续代码行, 新的连续代码行, 旧代码行在改动前出现的次数)。
TRANSPORT_EDITS = [
    (
        "a) 字段",
        ["private readonly Func<TimeSpan, CancellationToken, Task> delay;"],
        ["private readonly Func<TimeSpan, CancellationToken, Task> delay;",
         "private readonly Func<bool>? firewallServiceRunning;"],
        1,
    ),
    (
        "b) 构造函数参数",
        ["Func<TimeSpan, CancellationToken, Task>? delay = null)"],
        ["Func<TimeSpan, CancellationToken, Task>? delay = null, Func<bool>? firewallServiceRunning = null)"],
        1,
    ),
    (
        "c) 构造函数里保存",
        ["this.delay = delay ?? Task.Delay;"],
        ["this.delay = delay ?? Task.Delay;",
         "this.firewallServiceRunning = firewallServiceRunning;"],
        1,
    ),
    (
        "d) 起内核时现查",
        ["manager.Start(RenderConfiguration(configuration, KernelLog, status));"],
        ["var stack = firewallServiceRunning is null ? null : KernelStack.Pick(firewallServiceRunning());",
         "manager.Start(RenderConfiguration(configuration, KernelLog, status, stack));"],
        1,
    ),
    (
        "e) 渲染多一个协议栈参数",
        ["public static JsonElement RenderConfiguration(JsonElement configuration, bool kernelLog, KernelStatusEndpoint? status)"],
        ["public static JsonElement RenderConfiguration(JsonElement configuration, bool kernelLog, KernelStatusEndpoint? status)",
         "=> RenderConfiguration(configuration, kernelLog, status, null);",
         "public static JsonElement RenderConfiguration(JsonElement configuration, bool kernelLog, KernelStatusEndpoint? status, string? stack)"],
        1,
    ),
    (
        "f) 写进虚拟网卡入口",
        ['tuns[0]["route_address"] = new JsonArray(RouteGuard.TunRoutes.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());'],
        ['tuns[0]["route_address"] = new JsonArray(RouteGuard.TunRoutes.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());',
         'if (stack is not null) tuns[0]["stack"] = stack;'],
        1,
    ),
]

RUNTIME_EDITS = [
    (
        "ClientRuntime 装上真检查",
        ["var transport = new TunnelTransport(new SingBoxProcessManager(program, ClientSettings.ProductName, logger: log)) { KernelLog = testBuild };"],
        ["var transport = new TunnelTransport(new SingBoxProcessManager(program, ClientSettings.ProductName, logger: log),",
         "firewallServiceRunning: KernelStack.FirewallServiceRunning) { KernelLog = testBuild };"],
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
    ok = compare(STACK, code_lines(STACK_TEXT), code_lines(read(STACK)))
    base = base_ref()
    ok = compare(TRANSPORT, apply_edits(code_lines(git("show", f"{base}:{TRANSPORT}")), TRANSPORT_EDITS),
                 code_lines(read(TRANSPORT))) and ok
    ok = compare(RUNTIME, apply_edits(code_lines(git("show", f"{base}:{RUNTIME}")), RUNTIME_EDITS),
                 code_lines(read(RUNTIME))) and ok
    if ok:
        print("SHAPE 通过")
    return 0 if ok else 1


def normalized(text: str) -> list[str]:
    return [line.rstrip() for line in text.splitlines()]


def expected_tests() -> list[str]:
    base = normalized(git("show", f"{base_ref()}:{TESTS_FILE}"))
    if base.count(TESTS_ANCHOR) != 1:
        raise SystemExit("改动前的样子和契约对不上:DiagnosticsChannelTests.cs 里找不到 TransportConfiguration 那一行")
    i = base.index(TESTS_ANCHOR)
    return base[:i] + normalized(read(TESTS_SOURCE)) + base[i:]


def tests() -> int:
    if normalized(read(TESTS_FILE)) != expected_tests():
        print(f"TESTS 不通过:{TESTS_FILE} 应当是改动前的文件在 TransportConfiguration 之前原样插入 {TESTS_SOURCE}")
        return 1
    print("TESTS 通过")
    return 0


def write_tests() -> int:
    # 仓里一律 LF、无 BOM;按字节写,不让 Windows 的文本模式改换行。
    (ROOT / TESTS_FILE).write_bytes(("\n".join(expected_tests()) + "\n").encode("utf-8"))
    print(f"已写出 {TESTS_FILE}")
    return 0


def changed() -> set[str]:
    names = set(git("-c", "core.quotepath=false", "diff", "--name-only", base_ref()).split("\n"))
    names |= set(git("-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard").split("\n"))
    return {n.strip() for n in names if n.strip()}


def scope() -> int:
    extra = sorted(changed() - ALLOWED - {"docs/plans/checks/yc_fw_crash_stack_1207.py", TESTS_SOURCE})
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
