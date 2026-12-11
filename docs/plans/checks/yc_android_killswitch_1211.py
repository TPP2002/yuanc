"""验收脚本:安卓断网保护与重连(ANDROID-KILLSWITCH-1203,工单 yc-android-killswitch-1211)。
用法:python -I <本文件> core|app|shape
  core   清掉旧结果,经 scripts/android/gradle.py --no-libbox 跑 core 单测并判条数
  app    清掉旧产物,经 scripts/android/gradle.py 跑 App 规范检查与编调试包,再核安装包
  shape  静态核对:新文件、定稿文字、清单、调试接收器只在调试包、禁用写法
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

CLASS_MIN = {
    # 本单新增
    "ConnectionStateMachineTests": 8,
    "TunnelSessionTests": 18,
    "RecoveryLedgerTests": 4,
    "ConnectIntentStoreTests": 3,
    "ProtectionStoreTests": 4,
    "ConnectionViewProtectionTests": 10,
    "TunnelTextsProtectionTests": 4,
    "TunnelSnapshotProtectionTests": 3,
    "PairingEditorTests": 3,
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
    "TunAddressPlanTests": 9,
    "AndroidConfigRendererTunTests": 3,
    "ConnectionViewCopyTests": 6,
}
MIN_CORE_TESTS = sum(CLASS_MIN.values())
ABIS = {"arm64-v8a", "armeabi-v7a", "x86_64"}

PKG = "com/yuanc/client"
CORE_MAIN = ANDROID / "core" / "src" / "main" / "kotlin" / PKG / "core"
CORE_TEST = ANDROID / "core" / "src" / "test" / "kotlin" / PKG / "core"
APP_SRC = ANDROID / "app" / "src"
APP_MAIN = APP_SRC / "main"
APP_KT = APP_MAIN / "kotlin" / PKG

NEW_CORE_FILES = {
    "state/ConnectionStateMachine.kt": [
        "class ConnectionStateMachine", "enum class ConnectionEventKind", "enum class EffectKind",
        "enum class MessageKey", "2, 4, 8, 16, 32, 60",
    ],
    "tunnel/TunnelSession.kt": [
        "class TunnelSession(", "interface TunnelPort", "enum class StartOrigin",
        "fun start(origin: StartOrigin)", "fun userDisconnect()", "fun kernelDown()", "fun revoked()",
        "fun protectionRead(reading: ProtectionReading)", "fun destroyed()",
    ],
    "tunnel/RecoveryLedger.kt": ["class RecoveryLedger(", "WINDOW_MS = 600_000L", "LIMIT = 5"],
    "storage/ConnectIntentStore.kt": ["class ConnectIntentStore("],
    "protection/ProtectionReading.kt": ["data class ProtectionReading(", "val alwaysOn: Boolean",
                                        "val lockdown: Boolean", "val readAt: String"],
    "protection/ProtectionStore.kt": ["class ProtectionStore(", "ATOMIC_MOVE"],
    "storage/PairingEditor.kt": ["class PairingEditor(", "class PairingLockedException"],
}
NEW_CORE_TESTS = [
    "state/ConnectionStateMachineTests.kt", "tunnel/TunnelSessionTests.kt", "tunnel/RecoveryLedgerTests.kt",
    "storage/ConnectIntentStoreTests.kt", "protection/ProtectionStoreTests.kt",
    "ui/ConnectionViewProtectionTests.kt", "tunnel/TunnelTextsProtectionTests.kt",
    "tunnel/TunnelSnapshotProtectionTests.kt", "storage/PairingEditorTests.kt",
    "ui/ConnectionViewCopyTests.kt",
]
# 定稿文字:必须原样出现在 core 的 main 源码里
CORE_TEXTS = [
    "断网保护", "已打开", "没打开", "检测中…", "上次连接时开了", "上次连接时没开", "还没连接过",
    "去打开", "重新连接", "连接中不能更换或清除配对文件，请先断开。",
    "已连接 · 断网保护没打开", "连接中断了", "没能连上", "重连失败，手机上不了网",
    "连接反复中断，已停止自动重连", "连接中断提醒", "连接被关掉了",
    "没拿到 VPN 许可", "VPN 被别的应用占用", "还没导入配对文件",
    "登录已到期，请重新登录", "登录凭据不可用，请重新登录", "账号已停用，请联系管理员",
    "设备数量已达到上限，请联系管理员", "本设备已被吊销，请联系管理员", "请求参数不正确，请联系管理员",
    "服务器返回异常，请联系管理员",
]
# 删繁后不许再出现(负责人 2026-12-12:提示写得太啰嗦):在 core 与 app 的 main 源码里出现即判不过
GONE_TEXTS = [
    "连接断了会直接走国内网络", "为了不走国内网络", "正在重新连接…", "正在启动隧道…",
    "连上后，所有应用都从澳洲出口上网", '"所有应用都从澳洲出口上网"', "意外", "点这里", "请再点一次",
    "在系统弹窗里允许", "先导入再连接", "多次重连都没连上", "需人工处理",
    "靠它们挡住", "不关的话，系统可能在后台停掉连接", "有的手机另有这两个开关", "直到再次连接或重启手机",
    '重新登录。"', '联系管理员。"',
    "UNPROTECTED_DETAIL", "GUARDING_DETAIL", "UNPROTECTED_SUB", "CONNECTED_SUB", "CONNECTING_SUB",
    "RECONNECTING_SUB", "GUIDE_VPN_DESCRIPTION", "GUIDE_BATTERY_DESCRIPTION", "GUIDE_AUTOSTART_DESCRIPTION",
]
# 定稿文字:必须原样出现在 app 的 main 源码里
APP_TEXTS = [
    "断开连接？", "断开后手机上不了网，重新连接或关掉断网保护后恢复",
    "打开断网保护", "VPN 开关", "点本应用旁的齿轮，两个都打开", "关闭电池优化", "允许后台运行",
    "已关闭", "没关闭", "知道了", "GUIDE_VPN_HINT",
]
APP_NEEDED = {
    "tunnel/TunnelService.kt": [
        "START_STICKY", "isAlwaysOn()", "isLockdownEnabled()", "TunnelSession(",
        "PROTECTION_INTERVAL_MS = 60_000L", "EXTRA_RECOVER",
        "WATCH_DELAY_MS = 90_000L", "WATCH_INTERVAL_MS = 30_000L", "AlarmManager.ELAPSED_REALTIME", "watchPending(",
    ],
    "tunnel/TunnelNotification.kt": ["EXTRA_CONFIRM_DISCONNECT", "AlertNotifier.show("],
    "tunnel/TunnelStatusHub.kt": ["refreshProtection", "DebugControl"],
    "ipc/TunnelClient.kt": [
        "RECOVERY_WATCHDOG_MS = 20_000L", "REBIND_INTERVAL_MS = 2_000L", "refreshProtection", "onUnexpectedDeath",
        "TunnelContract.serviceRunning(",
    ],
    "ipc/TunnelContract.kt": [
        "EXTRA_RECOVER", "EXTRA_CONFIRM_DISCONNECT", "ACTION_WATCH", "fun serviceRunning(", "getRunningServices",
        "fun watchPending(",
    ],
    "ipc/AlertNotifier.kt": ["object AlertNotifier", "fun show(", "IMPORTANCE_HIGH"],
    "watch/TunnelWatchReceiver.kt": [
        "class TunnelWatchReceiver", "EXTRA_RECOVER", "TunnelContract.serviceRunning(", "AlertNotifier.show(",
    ],
    "PackageReplacedReceiver.kt": ["class PackageReplacedReceiver", "EXTRA_RECOVER"],
}
UI_NEEDED = [
    "Settings.ACTION_VPN_SETTINGS", "ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "isIgnoringBatteryOptimizations", "ACTION_APPLICATION_DETAILS_SETTINGS", "EXTRA_CONFIRM_DISCONNECT",
    "guide_seen",
]
MANIFEST_NEEDED = [
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "android.intent.action.MY_PACKAGE_REPLACED",
    ".PackageReplacedReceiver", 'android:launchMode="singleTop"', ".watch.TunnelWatchReceiver",
]
DEBUG_MANIFEST_NEEDED = [
    "com.yuanc.client.debug.KERNEL_DOWN", "com.yuanc.client.debug.FAIL_STARTS", "android.permission.DUMP",
    'android:process=":tunnel"', "DebugTunnelReceiver",
]
PREVIEW_NEEDED = [
    "yc.preview.protection", "yc.preview.last", "yc.preview.guarding", "yc.preview.guide",
    "yc.preview.battery", '"disconnect"', '"recovering"', '"abandoned"', '"retries"', '"gave_up"',
]
# 出现即判不过:名字 -> 原因
FORBIDDEN_IN_ANDROID_MAIN = {
    "fdfe:dcba": "虚拟网卡不配 IPv6 地址",
    "allowFamily": "不许放行某个地址族绕过 VPN",
    "allowBypass": "VPN 不许放行绕过(设计正本 §7)",
    "addDisallowedApplication": "不用系统的按应用排除(设计正本 §8)",
    "com.yuanc.client.debug.": "调试接收器只许出现在 src/debug",
}
# 纯逻辑文件里不许出现:线程、协程、墙钟(时间与调度都经注入)
PURE_FILES = ["state/ConnectionStateMachine.kt", "tunnel/TunnelSession.kt", "tunnel/RecoveryLedger.kt"]
PURE_FORBIDDEN = ["kotlinx.coroutines", "Thread", "System.currentTimeMillis", "Instant.now", "Executors"]


def read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def gradle(*tasks):
    argv = [sys.executable, str(ROOT / "scripts" / "android" / "gradle.py"), *tasks]
    code = subprocess.run(argv, cwd=ROOT, creationflags=FLAGS).returncode
    print(f"gradle.py {' '.join(tasks)} 退出码 {code}")
    return code


def sources(base, suffixes=(".kt", ".xml", ".aidl")):
    if not base.is_dir():
        return []
    return [p for p in sorted(base.rglob("*")) if p.is_file() and p.suffix in suffixes]


def joined(base):
    return "\n".join(read(p) for p in sources(base))


def missing(text, needles, label):
    if not text:
        return [f"缺文件 {label}"]
    return [f"{label} 缺「{n}」" for n in needles if n not in text]


def shape():
    bad = []
    for name, needles in NEW_CORE_FILES.items():
        bad += missing(read(CORE_MAIN / name), needles, f"core/{name}")
    for name in PURE_FILES:
        text = read(CORE_MAIN / name)
        bad += [f"core/{name} 不许用「{w}」:时间和调度经注入" for w in PURE_FORBIDDEN if w in text]
    core_text = joined(ANDROID / "core" / "src" / "main")
    if re.search(r"^\s*import\s+android\.", core_text, re.M):
        bad.append("core 源码不得引用 android.* 包")
    bad += [f"core 的 main 源码缺定稿文字「{t}」" for t in CORE_TEXTS if t not in core_text]
    app_text = joined(APP_MAIN)
    for t in GONE_TEXTS:
        for label, text in (("core", core_text), ("app", app_text)):
            if t in text:
                bad.append(f"{label} 的 main 源码还有删繁前的「{t}」")
    bad += [f"app 的 main 源码缺定稿文字「{t}」" for t in APP_TEXTS if t not in app_text]
    for name, needles in APP_NEEDED.items():
        bad += missing(read(APP_KT / name), needles, f"app/{name}")
    ui_text = read(APP_KT / "MainActivity.kt") + joined(APP_KT / "ui")
    bad += [f"界面源码(MainActivity 与 ui 包)缺「{n}」" for n in UI_NEEDED if n not in ui_text]
    bad += missing(read(APP_MAIN / "aidl" / PKG / "ipc" / "ITunnel.aidl"),
                   ["oneway void refreshProtection();"], "app/aidl/ITunnel.aidl")
    bad += missing(read(APP_MAIN / "AndroidManifest.xml"), MANIFEST_NEEDED, "app/src/main/AndroidManifest.xml")
    bad += missing(read(APP_SRC / "debug" / "AndroidManifest.xml"), DEBUG_MANIFEST_NEEDED,
                   "app/src/debug/AndroidManifest.xml")
    bad += missing(read(APP_SRC / "debug" / "kotlin" / PKG / "tunnel" / "DebugTunnelReceiver.kt"),
                   ["class DebugTunnelReceiver", "TunnelStatusHub.debug"], "app/src/debug/.../DebugTunnelReceiver.kt")
    bad += missing(read(APP_SRC / "debug" / "kotlin" / PKG / "ui" / "PreviewIntent.kt"), PREVIEW_NEEDED,
                   "app/src/debug/.../PreviewIntent.kt")
    if "DebugTunnelReceiver" in joined(APP_SRC / "release") + joined(APP_MAIN):
        bad.append("DebugTunnelReceiver 只许出现在 src/debug")
    for base in (ANDROID / "core" / "src" / "main", APP_MAIN, APP_SRC / "release"):
        for path in sources(base):
            text = read(path)
            for needle, why in FORBIDDEN_IN_ANDROID_MAIN.items():
                if needle in text:
                    bad.append(f"{path.relative_to(ANDROID).as_posix()} 出现「{needle}」:{why}")
    for path in sources(APP_KT):
        rel = path.relative_to(APP_KT).as_posix()
        if not rel.startswith("tunnel/") and "import com.yuanc.client.tunnel" in read(path):
            bad.append(f"app/{rel} 引用了隧道包:只有隧道包能碰连接库,别的包经 TunnelContract 用类名字符串")
    for name in NEW_CORE_TESTS:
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
        for cls in ("core/state/ConnectionStateMachine", "core/tunnel/TunnelSession",
                    "core/protection/ProtectionStore", "core/storage/PairingEditor",
                    "tunnel/TunnelService", "tunnel/DebugTunnelReceiver", "PackageReplacedReceiver"):
            if f"L{PKG}/{cls};".encode() not in dex:
                bad.append(f"安装包的 dex 里没有 {PKG}/{cls}")
        if b"fdfe:dcba" in dex:
            bad.append("安装包的 dex 里有虚拟网卡的 IPv6 地址 fdfe:dcba")
    for line in bad:
        print(line)
    print("安装包核对通过" if not bad else f"安装包共 {len(bad)} 处不符")
    return code or (1 if bad else 0)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"core": core, "app": app, "shape": shape}.get(command, lambda: print(__doc__) or 2)())
