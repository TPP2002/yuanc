"""验收脚本:IPv6 直连探测要对方真回 TLS 握手才算能直连(WINCLIENT-FW-STOPPED-VM-1204)。
用法:python <本文件> write-tests|tests|shape|scope"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PRODUCT = "winclient/WinClient.Core/Environment/EnvironmentSelfCheck.cs"
TEST = "winclient/WinClient.Tests/Ipv6ProbeTests.cs"
TEST_SOURCE = "docs/plans/checks/yc_ipv6_probe_tls_1204_tests.txt"
ALLOWED = {PRODUCT, TEST}

USINGS_AFTER = "using System.Net.Sockets;"
USINGS_ADD = ["using System.Net.Security;"]

OLD_CLASS_START = "public sealed class SocketIpv6Probe : IIpv6Probe"
NEW_CLASS = r'''public sealed class SocketIpv6Probe : IIpv6Probe
{
private readonly IPEndPoint endpoint;
private readonly string host;
private readonly TimeSpan limit;
public SocketIpv6Probe() : this(new IPEndPoint(IPAddress.Parse("2606:4700:4700::1111"), 443), "one.one.one.one", TimeSpan.FromSeconds(5)) { }
internal SocketIpv6Probe(IPEndPoint endpoint, string host, TimeSpan limit)
{
this.endpoint = endpoint;
this.host = host;
this.limit = limit;
}
public async Task<bool> CanReachAsync(CancellationToken token)
{
try
{
using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
timeout.CancelAfter(limit);
using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
await socket.ConnectAsync(endpoint, timeout.Token).ConfigureAwait(false);
await using var stream = new NetworkStream(socket, ownsSocket: false);
await using var tls = new SslStream(stream, leaveInnerStreamOpen: true);
var options = new SslClientAuthenticationOptions { TargetHost = host, RemoteCertificateValidationCallback = (_, _, _, _) => true };
await tls.AuthenticateAsClientAsync(options, timeout.Token).ConfigureAwait(false);
return true;
}
catch (Exception) { return false; }
}
}'''.splitlines()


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


def expected_product() -> list[str]:
    base = code_lines(git("show", f"{base_ref()}:{PRODUCT}"))
    if base.count(USINGS_AFTER) != 1 or base.count(OLD_CLASS_START) != 1:
        raise SystemExit("改动前的样子和契约对不上:找不到 using 行或 SocketIpv6Probe 类")
    i = base.index(USINGS_AFTER)
    base = base[: i + 1] + USINGS_ADD + base[i + 1 :]
    start = base.index(OLD_CLASS_START)
    depth, end = 0, None
    for j in range(start, len(base)):
        depth += base[j].count("{") - base[j].count("}")
        if j > start and depth == 0:
            end = j
            break
    if end is None:
        raise SystemExit("改动前的样子和契约对不上:SocketIpv6Probe 类没有收尾")
    return base[:start] + [line.strip() for line in NEW_CLASS if line.strip()] + base[end + 1 :]


def shape() -> int:
    want = expected_product()
    have = code_lines((ROOT / PRODUCT).read_text(encoding="utf-8-sig"))
    for n, (w, h) in enumerate(zip(want, have, strict=False), 1):
        if w != h:
            print(f"SHAPE 不通过:第 {n} 个代码行应为\n  {w}\n现在是\n  {h}")
            return 1
    if len(want) != len(have):
        print(f"SHAPE 不通过:代码行数应为 {len(want)},现在是 {len(have)}")
        return 1
    print("SHAPE 通过")
    return 0


def normalized(path: Path) -> list[str]:
    return [line.rstrip() for line in path.read_text(encoding="utf-8-sig").splitlines()]


def tests() -> int:
    target = ROOT / TEST
    if not target.exists():
        print(f"TESTS 不通过:{TEST} 不存在")
        return 1
    if normalized(target) != normalized(ROOT / TEST_SOURCE):
        print(f"TESTS 不通过:{TEST} 和正本 {TEST_SOURCE} 不一样")
        return 1
    print("TESTS 通过")
    return 0


def write_tests() -> int:
    text = (ROOT / TEST_SOURCE).read_text(encoding="utf-8-sig")
    (ROOT / TEST).write_text(text, encoding="utf-8")
    print(f"已写出 {TEST}")
    return 0


def scope() -> int:
    changed = set(git("diff", "--name-only", base_ref()).split())
    changed |= set(git("ls-files", "--others", "--exclude-standard").split())
    extra = sorted(path for path in changed if path not in ALLOWED)
    if extra:
        print("SCOPE 不通过:改动了范围外的文件:\n  " + "\n  ".join(extra))
        return 1
    print("SCOPE 通过")
    return 0


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    handlers = {"shape": shape, "tests": tests, "scope": scope, "write-tests": write_tests}
    if action not in handlers:
        print(__doc__)
        sys.exit(2)
    sys.exit(handlers[action]())
