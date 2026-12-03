"""验收脚本:安卓 App 连得上:隧道进程、连接与断开、出口核验(ANDROID-CONNECT-1203 第二单 yc-android-tunnel-1204)。
用法:python -I <本文件> core|app|shape
  core   清掉旧结果,经 scripts/android/gradle.py --no-libbox 跑 core 单测并判结果
  app    清掉旧产物,经 scripts/android/gradle.py 跑 App 规范检查与编调试包,再核安装包和合并后的清单
  shape  静态核对:两个进程的隔离、隧道服务、进程间接口、界面文字、权限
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
NS = "{http://schemas.android.com/apk/res/android}"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

MIN_CORE_TESTS = 133   # 第一单合并后 core 共 120 条,本单至少新增 13 条
CLASS_MIN = {
    # 本单新增
    "TunSlotTests": 7,
    "TunnelSnapshotTests": 4,
    "TunnelTextsTests": 1,
    "AndroidConfigRendererTextTests": 1,
    # 第一单合并时各类的条数,一条不许少
    "PairingTests": 85,
    "ExitCheckCycleTests": 8,
    "ExitTraceTests": 7,
    "RedactingLogTests": 6,
    "PairingStoreTests": 6,
    "PairingTextTests": 4,
    "PairingSessionSourceTests": 3,
    "ConnectionStateTests": 1,
}
ABIS = {"arm64-v8a", "armeabi-v7a", "x86_64"}
PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.CHANGE_NETWORK_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED",
    "android.permission.POST_NOTIFICATIONS",
}
# androidx.core 自己往合并清单里加的,不是我们申请的。
PERMISSIONS_FROM_LIBRARIES = {"com.yuanc.client.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"}
SERVICE = "com.yuanc.client.tunnel.TunnelService"

CORE_MAIN = ANDROID / "core" / "src" / "main" / "kotlin" / "com" / "yuanc" / "client" / "core"
CORE_NEEDED = {
    "tunnel/TunSlot.kt": ["class TunSlot<T : AutoCloseable>", "fun acquire(fingerprint: String, open: () -> T): T",
                          "fun release()"],
    "tunnel/TunnelSnapshot.kt": ["data class TunnelSnapshot(", "fun encode(): String",
                                 "fun decode(text: String): TunnelSnapshot"],
    "tunnel/TunnelTexts.kt": ["object TunnelTexts"],
    "render/AndroidConfigRenderer.kt": ["fun renderText(node: NodeInfo): String"],
}
CORE_TEXTS = [
    "还没有导入配对文件，先导入再连接。",
    "没拿到系统的 VPN 许可。再点「连接」并在系统弹窗里允许。",
    "别的 VPN 应用占用了 VPN。再点「连接」并在系统弹窗里允许。",
    "连接没能启动，请再点一次「连接」。",
    "VPN 被系统或别的应用关掉了。",
    "连接意外中断了，请重新连接。",
    "连接状态",
]
APP_MAIN = ANDROID / "app" / "src" / "main"
APP_KT = APP_MAIN / "kotlin" / "com" / "yuanc" / "client"
TUNNEL_DIR = APP_KT / "tunnel"
APP_NEEDED = {
    "tunnel/TunnelService.kt": ["class TunnelService", "VpnService()", "startForeground(", "SecurityException",
                                "IllegalStateException", "prepare(", "TunnelContract.EXTRA_USER_START",
                                "TunnelContract.ACTION_STOP", "TunnelContract.ACTION_BIND", "SERVICE_INTERFACE",
                                "START_NOT_STICKY", "onRevoke", "stopSelf()", "PairingRepository(",
                                "AndroidConfigRenderer.renderText(", "STOP_FOREGROUND_REMOVE",
                                "KernelHost.deleteConfigSnapshot(", "executor.shutdown()"],
    "tunnel/KernelHost.kt": ["CommandServerHandler", "CommandServer(", "Libbox.setup(", "SetupOptions",
                             "startOrReloadService(", "OverrideOptions()", "closeService()", ".close()",
                             "configuration.json", "fixAndroidStack", "fun deleteConfigSnapshot(",
                             "fun reload()"],
    "tunnel/LibboxPlatform.kt": ["PlatformInterface", "fun openTun(", "establish()", "setSession(", "protect(",
                                 "getConnectionOwnerUid", "INVALID_UID", "fun localDNSTransport()",
                                 "fun findConnectionOwner(", "fun getInterfaces()",
                                 "fun startDefaultInterfaceMonitor("],
    "tunnel/DefaultNetworkMonitor.kt": ["registerBestMatchingNetworkCallback", "requestNetwork",
                                        "updateDefaultInterface", "移植自 SagerNet/sing-box-for-android"],
    "tunnel/ExitProbe.kt": ["https://1.1.1.1/cdn-cgi/trace", "TRANSPORT_VPN", "ownerUid", "openConnection",
                            "ExitTrace.parse(", "5000", "65536"],
    "tunnel/ExitChecker.kt": ["ExitCheckCycle(", "ExitTexts.PAIRING_UNVERIFIABLE", "probeStarting()",
                              "onResult("],
    "tunnel/TunnelStatusHub.kt": ["object TunnelStatusHub", "RemoteCallbackList", "ITunnel.Stub",
                                  "MutableStateFlow"],
    "tunnel/TunnelNotification.kt": ["NotificationChannel", "TunnelTexts.NOTIFICATION_CHANNEL",
                                     "TunnelTexts.NOTIFICATION_DISCONNECT", "FLAG_IMMUTABLE"],
    "tunnel/LogcatSink.kt": ["LogSink", "android.util.Log", "YcTunnel"],
    "ipc/TunnelContract.kt": ["object TunnelContract", '"com.yuanc.client.tunnel.TunnelService"',
                              '"com.yuanc.client.action.BIND_TUNNEL"', '"com.yuanc.client.action.STOP"',
                              '"com.yuanc.client.extra.USER_START"'],
    "ipc/TunnelClient.kt": ["class TunnelClient", "ServiceConnection", "bindService(", "onBindingDied",
                            "onServiceDisconnected", "TunnelTexts.INTERRUPTED", "StateFlow<TunnelSnapshot>",
                            "linkToDeath(", "binderDied", "Looper.getMainLooper()"],
    "MainActivity.kt": ["VpnService.prepare(", "startForegroundService(", "POST_NOTIFICATIONS",
                        "TunnelClient(", "TunnelTexts.VPN_DENIED", "registerForActivityResult("],
    "ui/HomeScreen.kt": ["ConnectionState.", "ExitStatus.", "ProviderException"],
}
APP_TEXTS = ["出口：", "断开"]
AIDL = APP_MAIN / "aidl" / "com" / "yuanc" / "client" / "ipc"
AIDL_NEEDED = {
    "ITunnel.aidl": ["package com.yuanc.client.ipc;", "interface ITunnel", "String snapshot();",
                     "void register(ITunnelCallback callback);", "oneway void unregister(ITunnelCallback callback);",
                     "oneway void disconnect();"],
    "ITunnelCallback.aidl": ["package com.yuanc.client.ipc;", "oneway interface ITunnelCallback",
                             "void onSnapshot(String json);"],
}
FORBIDDEN_IN_APP = {
    "allowBypass": "VPN 不许放行绕过(设计正本 §7)",
    "addDisallowedApplication": "不用系统自带的按应用排除(设计正本 §8)",
    "addAllowedApplication": "不用系统自带的按应用放行(设计正本 §8)",
    "detachFd": "网卡描述符由 Kotlin 持有,不许交出所有权(设计正本 §5 第 6 条)",
    "setHttpProxy": "不设系统 HTTP 代理",
    "getSharedPreferences": "两个进程共享的设置不用 SharedPreferences(设计正本 §5 第 2 条)",
    "SharedPreferences": "两个进程共享的设置不用 SharedPreferences(设计正本 §5 第 2 条)",
    "DataStore": "两个进程共享的设置不用 DataStore(设计正本 §5 第 2 条)",
    "printStackTrace": "日志只经 RedactingLog 写",
    "println(": "日志只经 RedactingLog 写",
    "kotlinx.serialization": "app 编译期看不到序列化库,只许调 TunnelSnapshot 的 encode()、decode()",
}


def gradle(*tasks):
    argv = [sys.executable, str(ROOT / "scripts" / "android" / "gradle.py"), *tasks]
    code = subprocess.run(argv, cwd=ROOT, creationflags=FLAGS).returncode
    print(f"gradle.py {' '.join(tasks)} 退出码 {code}")
    return code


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


def merged_manifest():
    found = sorted((APP_BUILD / "intermediates" / "merged_manifest" / "debug").rglob("AndroidManifest.xml"))
    return found[0] if found else None


def check_manifest(root):
    bad = []
    if root.get("package") != "com.yuanc.client":
        bad.append(f"应用编号应为 com.yuanc.client,实为 {root.get('package')}")
    sdk = root.find("uses-sdk")
    if sdk is None or sdk.get(NS + "minSdkVersion") != "30" or sdk.get(NS + "targetSdkVersion") != "35":
        bad.append("合并后的清单里 minSdkVersion 应为 30、targetSdkVersion 应为 35")
    permissions = {p.get(NS + "name") for p in root.findall("uses-permission")}
    missing = PERMISSIONS - permissions
    extra = permissions - PERMISSIONS - PERMISSIONS_FROM_LIBRARIES
    if missing:
        bad.append(f"合并后的清单缺权限:{sorted(missing)}")
    if extra:
        bad.append(f"合并后的清单多出契约没写的权限:{sorted(extra)}")
    application = root.find("application")
    if application is None:
        return bad + ["合并后的清单没有 application"]
    if application.get(NS + "allowBackup") != "false":
        bad.append("application 必须 allowBackup=false")
    service = next((s for s in application.findall("service") if s.get(NS + "name") == SERVICE), None)
    if service is None:
        return bad + [f"合并后的清单里没有服务 {SERVICE}"]
    expect = {"process": ":tunnel", "exported": "false", "permission": "android.permission.BIND_VPN_SERVICE",
              "foregroundServiceType": "systemExempted"}
    for key, value in expect.items():
        if service.get(NS + key) != value:
            bad.append(f"隧道服务的 android:{key} 应为 {value},实为 {service.get(NS + key)}")
    actions = {a.get(NS + "name") for f in service.findall("intent-filter") for a in f.findall("action")}
    if actions != {"android.net.VpnService"}:
        bad.append(f"隧道服务的意图过滤只认 android.net.VpnService,实为 {sorted(actions)}")
    for activity in application.findall("activity"):
        if activity.get(NS + "process"):
            bad.append(f"界面 {activity.get(NS + 'name')} 不得另设进程")
    return bad


def app():
    shutil.rmtree(APP_BUILD / "outputs", ignore_errors=True)
    shutil.rmtree(APP_BUILD / "intermediates" / "merged_manifest", ignore_errors=True)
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
        bad += [f"安装包缺 lib/{abi}/libbox.so" for abi in sorted(ABIS) if f"lib/{abi}/libbox.so" not in names]
        for cls in (b"Lcom/yuanc/client/tunnel/TunnelService;", b"Lcom/yuanc/client/ipc/ITunnel;",
                    b"Lio/nekohasekai/libbox/CommandServer;"):
            if cls not in dex:
                bad.append(f"安装包的 dex 里没有 {cls.decode()}")
    manifest = merged_manifest()
    if manifest is None:
        bad.append("找不到合并后的清单 merged_manifest/debug/**/AndroidManifest.xml")
    else:
        bad += check_manifest(ET.parse(manifest).getroot())
    for line in bad:
        print(line)
    print("安装包核对通过" if not bad else f"安装包共 {len(bad)} 处不符")
    return code or (1 if bad else 0)


def read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def needles(base, table, label):
    bad = []
    for rel, items in table.items():
        text = read(base / rel)
        if not text:
            bad.append(f"缺文件 {label}/{rel}")
            continue
        bad += [f"{label}/{rel} 缺「{n}」" for n in items if n not in text]
    return bad


def sources(base, suffixes):
    if not base.is_dir():
        return []
    return [p for p in sorted(base.rglob("*")) if p.is_file() and p.suffix in suffixes]


def shape():
    bad = needles(CORE_MAIN, CORE_NEEDED, "core")
    core_text = "\n".join(read(p) for p in sources(CORE_MAIN, {".kt"}))
    bad += [f"core 源码里没有正式文字「{t}」" for t in CORE_TEXTS if t not in core_text]
    if re.search(r"^\s*import\s+android\.", core_text, re.M):
        bad.append("core 源码不得引用 android.* 包")
    bad += needles(APP_KT, APP_NEEDED, "app")
    bad += needles(AIDL, AIDL_NEEDED, "aidl")
    app_files = sources(APP_MAIN, {".kt", ".xml", ".aidl"})
    app_text = "\n".join(read(p) for p in app_files)
    bad += [f"app 源码里没有正式文字「{t}」" for t in APP_TEXTS if t not in app_text]
    for needle, why in FORBIDDEN_IN_APP.items():
        if needle in app_text:
            bad.append(f"app 源码出现「{needle}」:{why}")
    if re.search(r'"sing-box', app_text):
        bad.append("app 源码里不得有以 sing-box 开头的字符串(设计正本 §4 附加条款)")
    tunnel_text = "\n".join(read(p) for p in sources(TUNNEL_DIR, {".kt"}))
    if "io.nekohasekai.libbox" not in tunnel_text:
        bad.append("隧道包 com.yuanc.client.tunnel 里没有用到连接库")
    for needle in ("TunSlot", "registerSecrets(", "registerSecret("):
        if needle not in tunnel_text:
            bad.append(f"隧道包里没有「{needle}」")
    for path in app_files:
        rel = path.relative_to(APP_MAIN).as_posix()
        text = read(path)
        in_tunnel = path.is_relative_to(TUNNEL_DIR)
        if not in_tunnel and ("io.nekohasekai" in text or "go.Seq" in text or "Libbox" in text):
            bad.append(f"{rel}:连接库只许在隧道包里用(设计正本 §5 第 1 条)")
        if (path.suffix == ".kt" and not in_tunnel and "com.yuanc.client.tunnel" in text
                and path.name != "TunnelContract.kt"):
            bad.append(f"{rel}:界面进程的代码不得引用隧道包,经 TunnelContract 的类名字符串找服务")
        if "android.util.Log" in text and path.name != "LogcatSink.kt":
            bad.append(f"{rel}:只有 tunnel/LogcatSink.kt 能直接写安卓日志")
    manifest = read(APP_MAIN / "AndroidManifest.xml")
    for needle in ('android:name=".tunnel.TunnelService"', 'android:process=":tunnel"',
                   'android:foregroundServiceType="systemExempted"',
                   'android:permission="android.permission.BIND_VPN_SERVICE"', "android.net.VpnService",
                   'tools:ignore="ForegroundServicePermission"', 'android:allowBackup="false"'):
        if needle not in manifest:
            bad.append(f"源清单缺「{needle}」")
    declared = set(re.findall(r'<uses-permission\s+android:name="([^"]+)"', manifest))
    if declared != PERMISSIONS:
        bad.append(f"源清单申请的权限应恰为 {sorted(PERMISSIONS)},实为 {sorted(declared)}")
    if "android:debuggable" in manifest:
        bad.append("源清单不得写 android:debuggable")
    if not (APP_MAIN / "res" / "drawable" / "ic_stat_tunnel.xml").is_file():
        bad.append("缺通知小图标 res/drawable/ic_stat_tunnel.xml")
    guide = read(ROOT / "docs" / "开工须知-安卓.md")
    for needle in ("## 3. 两个进程", ":tunnel", "TunnelContract", "configuration.json"):
        if needle not in guide:
            bad.append(f"docs/开工须知-安卓.md 缺「{needle}」")
    for line in bad:
        print(line)
    print("形状核对通过" if not bad else f"共 {len(bad)} 处不符")
    return 1 if bad else 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"core": core, "app": app, "shape": shape}.get(command, lambda: print(__doc__) or 2)())
