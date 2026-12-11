"""验收脚本:安卓网卡地址两处改法(ANDROID-TUN-FAKE-CONNECTED-1211,工单 yc-android-tun-addr-1211)。
用法:python -I <本文件> core|app|shape
  core   清掉旧结果,经 scripts/android/gradle.py --no-libbox 跑 core 单测并判条数
  app    清掉旧产物,经 scripts/android/gradle.py 跑 App 规范检查与编调试包,再核安装包
  shape  静态核对:地址方案、建网卡的写法、配置里的网卡地址、开工须知
调度台可能把每条验收派到不同机器,所以跑和判放在同一条里。
"""

import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ANDROID = ROOT / "android"
CORE_RESULTS = ANDROID / "core" / "build" / "test-results" / "test"
APP_BUILD = ANDROID / "app" / "build"
APK = APP_BUILD / "outputs" / "apk" / "debug" / "app-debug.apk"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

MIN_CORE_TESTS = 178   # 界面卡合并后 core 共 169 条,本单至少新增 9 条
CLASS_MIN = {
    # 本单新增
    "TunAddressPlanTests": 6,
    "AndroidConfigRendererTunTests": 3,
    # 原有各类,一条不许少
    "ConnectionViewTests": 16,
    "ExportTimeTests": 6,
    "LicenseTextTests": 4,
    "NoticesTests": 3,
    "ExitCheckCycleTests": 10,
    "TunnelSnapshotTests": 5,
    "TunnelTextsTests": 2,
    "PairingTests": 87,
    "ExitTraceTests": 7,
    "RedactingLogTests": 6,
    "PairingStoreTests": 6,
    "PairingTextTests": 4,
    "PairingSessionSourceTests": 3,
    "ConnectionStateTests": 1,
    "TunSlotTests": 8,
    "AndroidConfigRendererTextTests": 1,
}
ABIS = {"arm64-v8a", "armeabi-v7a", "x86_64"}

CORE_MAIN = ANDROID / "core" / "src" / "main" / "kotlin" / "com" / "yuanc" / "client" / "core"
CORE_TEST = ANDROID / "core" / "src" / "test" / "kotlin" / "com" / "yuanc" / "client" / "core"
APP_MAIN = ANDROID / "app" / "src" / "main"
PLATFORM = APP_MAIN / "kotlin" / "com" / "yuanc" / "client" / "tunnel" / "LibboxPlatform.kt"
RENDERER = CORE_MAIN / "render" / "AndroidConfigRenderer.kt"
PLAN = CORE_MAIN / "tunnel" / "TunAddressPlan.kt"

PLAN_NEEDED = ["object TunAddressPlan", "data class Plan(",
               "fun plan(inet4: List<Pair<String, Int>>, inet6: List<Pair<String, Int>>): Plan"]
PLATFORM_NEEDED = [
    "import com.yuanc.client.core.tunnel.TunAddressPlan",
    "TunAddressPlan.plan(a4, a6)",
    "plan.addresses.forEach { builder.addAddress(it.first, it.second) }",
    "plan.routes.forEach { builder.addRoute(IpPrefix(InetAddress.getByName(it.first), it.second)) }",
    "plan.routes.forEach { builder.addRoute(it.first, it.second) }",
    "先删后加",
]
RENDERER_NEEDED = [
    'put("address",buildJsonArray { add("172.19.0.1/30") })',
    'put("stack","system")',
    'put("ip_version",6)',
    'put("strategy","ipv4_only")',
    "只配 IPv4",
]
GUIDE_NEEDED = ["## 6. 网卡地址的两条规矩", "TunAddressPlan", "/32", "先删后加", "只配 IPv4", "allowFamily", "等 1 秒"]
# 出现即判不过:名字 -> 原因
FORBIDDEN_IN_ANDROID_MAIN = {
    "fdfe:dcba": "虚拟网卡不再配 IPv6 地址(配了,连接库开 IPv6 接收端口要等 1 秒重试)",
    "allowFamily": "不许放行某个地址族绕过 VPN:没配 IPv6 时要靠系统把 IPv6 拦掉",
    "allowBypass": "VPN 不许放行绕过(设计正本 §7)",
}


def read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def gradle(*tasks):
    argv = [sys.executable, str(ROOT / "scripts" / "android" / "gradle.py"), *tasks]
    code = subprocess.run(argv, cwd=ROOT, creationflags=FLAGS).returncode
    print(f"gradle.py {' '.join(tasks)} 退出码 {code}")
    return code


def missing(path, needles, label):
    text = read(path)
    if not text:
        return [f"缺文件 {label}"]
    return [f"{label} 缺「{n}」" for n in needles if n not in text]


def sources(base):
    if not base.is_dir():
        return []
    return [p for p in sorted(base.rglob("*")) if p.is_file() and p.suffix in {".kt", ".xml", ".aidl"}]


def shape():
    bad = missing(PLAN, PLAN_NEEDED, "core/tunnel/TunAddressPlan.kt")
    bad += missing(PLATFORM, PLATFORM_NEEDED, "app/tunnel/LibboxPlatform.kt")
    bad += missing(RENDERER, RENDERER_NEEDED, "core/render/AndroidConfigRenderer.kt")
    bad += missing(ROOT / "docs" / "开工须知-安卓.md", GUIDE_NEEDED, "docs/开工须知-安卓.md")
    platform = read(PLATFORM)
    if "(a4 + a6).forEach" in platform:
        bad.append("LibboxPlatform.kt 还在把配置里的前缀原样交给系统((a4 + a6).forEach)")
    if len(re.findall(r"builder\.addAddress\(", platform)) != 1:
        bad.append("LibboxPlatform.kt 里 builder.addAddress( 应恰好一处,且走 TunAddressPlan 的结果")
    core_text = "\n".join(read(p) for p in sources(CORE_MAIN))
    if re.search(r"^\s*import\s+android\.", core_text, re.M):
        bad.append("core 源码不得引用 android.* 包")
    for base in (ANDROID / "core" / "src" / "main", APP_MAIN):
        for path in sources(base):
            text = read(path)
            for needle, why in FORBIDDEN_IN_ANDROID_MAIN.items():
                if needle in text:
                    bad.append(f"{path.relative_to(ANDROID).as_posix()} 出现「{needle}」:{why}")
    for name in ("tunnel/TunAddressPlanTests.kt", "render/AndroidConfigRendererTunTests.kt"):
        text = read(CORE_TEST / name)
        if not text:
            bad.append(f"缺测试文件 core/src/test/.../{name}")
        elif re.search(r"@Disabled|assumeTrue|assumeFalse", text):
            bad.append(f"{name} 里不许跳过测试")
    for line in bad:
        print(line)
    print("形状核对通过" if not bad else f"共 {len(bad)} 处不符")
    return 1 if bad else 0


def core():
    shutil.rmtree(CORE_RESULTS, ignore_errors=True)
    code = gradle("--no-libbox", ":core:test")
    files = sorted(CORE_RESULTS.glob("TEST-*.xml"))
    if not files:
        print(f"没有测试结果:{CORE_RESULTS}")
        return 1
    total = failures = errors = skipped = 0
    per_class = {}
    for path in files:
        suite = ET.parse(path).getroot()
        count = int(suite.get("tests", "0"))
        total += count
        failures += int(suite.get("failures", "0"))
        errors += int(suite.get("errors", "0"))
        skipped += int(suite.get("skipped", "0"))
        name = suite.get("name", "").rsplit(".", 1)[-1]
        per_class[name] = per_class.get(name, 0) + count
    print(f"用例 {total},失败 {failures},出错 {errors},跳过 {skipped}")
    bad = []
    if total < MIN_CORE_TESTS:
        bad.append(f"core 用例数 {total} 少于 {MIN_CORE_TESTS}")
    for name, need in CLASS_MIN.items():
        have = per_class.get(name, 0)
        if have < need:
            bad.append(f"测试类 {name} 有 {have} 条,至少要 {need} 条")
    if failures or errors or skipped:
        bad.append("失败、出错、跳过都必须是 0")
    for line in bad:
        print(line)
    return code or (1 if bad else 0)


def app():
    shutil.rmtree(APP_BUILD / "outputs", ignore_errors=True)
    code = gradle(":app:lintDebug", ":app:assembleDebug")
    bad = []
    if not APK.is_file():
        bad.append(f"没有调试包:{APK}")
    else:
        with zipfile.ZipFile(APK) as archive:
            names = set(archive.namelist())
            dex = b"".join(archive.read(n) for n in sorted(names) if re.fullmatch(r"classes\d*\.dex", n))
        abis = {n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2}
        if abis != ABIS:
            bad.append(f"安装包里的处理器种类应为 {sorted(ABIS)},实为 {sorted(abis)}")
        for cls in (b"Lcom/yuanc/client/core/tunnel/TunAddressPlan;", b"Lcom/yuanc/client/tunnel/TunnelService;",
                    b"Lcom/yuanc/client/tunnel/LibboxPlatform;"):
            if cls not in dex:
                bad.append(f"安装包的 dex 里没有 {cls.decode()}")
        if b"fdfe:dcba" in dex:
            bad.append("安装包的 dex 里还有虚拟网卡的 IPv6 地址 fdfe:dcba")
    for line in bad:
        print(line)
    print("安装包核对通过" if not bad else f"安装包共 {len(bad)} 处不符")
    return code or (1 if bad else 0)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"core": core, "app": app, "shape": shape}.get(command, lambda: print(__doc__) or 2)())
