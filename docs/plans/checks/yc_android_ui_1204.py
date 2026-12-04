"""验收脚本:安卓 App 四页签界面、连接状态圆、关于与开源许可(ANDROID-UI-1203,工单 yc-android-ui-1204)。
用法:python -I <本文件> shape|core|app|deps
  shape  静态核对:文件分工、正式文字、色值与字号只在令牌文件、动效门、调试预览只进调试包、许可证资产、构建文件
  core   清掉旧结果,经 scripts/android/gradle.py --no-libbox 跑 core 单测并判条数
  app    清掉旧产物,经 scripts/android/gradle.py 跑规范检查、编调试包、编发行包的 Kotlin,
         核安装包与合并后的清单,再核开源许可清单是否盖住发行包的全部依赖分组
  deps   只列发行包运行时依赖的分组(给派单方查用,不判)
调度台可能把每条验收派到不同机器,所以跑和判放在同一条里。
"""

import hashlib
import json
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

APP_SRC = ANDROID / "app" / "src"
APP_MAIN = APP_SRC / "main"
APP_KT = APP_MAIN / "kotlin" / "com" / "yuanc" / "client"
UI = APP_KT / "ui"
DEBUG_UI = APP_SRC / "debug" / "kotlin" / "com" / "yuanc" / "client" / "ui"
RELEASE_UI = APP_SRC / "release" / "kotlin" / "com" / "yuanc" / "client" / "ui"
CORE_MAIN = ANDROID / "core" / "src" / "main" / "kotlin" / "com" / "yuanc" / "client" / "core"
CORE_UI = CORE_MAIN / "ui"
ASSETS = APP_MAIN / "assets" / "licenses"
LOCK = ANDROID / "third_party" / "libbox.lock.json"
APP_GRADLE = ANDROID / "app" / "build.gradle.kts"

MIN_CORE_TESTS = 169   # CONNECT 卡合并后 core 共 134 条,本单至少新增 35 条
CLASS_MIN = {
    # 本单新增
    "ConnectionViewTests": 16,
    "ExportTimeTests": 6,
    "LicenseTextTests": 4,
    "NoticesTests": 3,
    # 本单加条数
    "ExitCheckCycleTests": 10,
    "TunnelSnapshotTests": 5,
    "TunnelTextsTests": 2,
    "PairingTests": 87,
    # 原有各类,一条不许少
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
PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.CHANGE_NETWORK_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED",
    "android.permission.POST_NOTIFICATIONS",
}
PERMISSIONS_FROM_LIBRARIES = {"com.yuanc.client.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"}

# 设计令牌:与电脑版 docs/design/2026-10-22-客户端界面/样张-主窗口.html、安卓样张 样张-手机.html 同一套
LIGHT_HEX = ["fbfbfa", "ffffff", "f6f6f5", "eeeeed", "e4e4e2", "d2d2cf", "8a8a85", "1a1a19", "5c5c58", "6b6b66",
             "2c7a45", "e8f4ec", "7d5609", "fdf3e0", "b3382f", "fdecea", "2b5fa8", "e8f0fb", "2e2e2c", "000000"]
DARK_HEX = ["0d0d0e", "151516", "1b1b1d", "232326", "242426", "343437", "6a6a6f", "e7e7e8", "9a9a9e", "8d8d92",
            "6fbf82", "17251b", "d9a441", "241d10", "e0736a", "2a1715", "6d9eea", "141d2b", "8e8e8e", "d3d3d5"]
SPEC_HEX = ["4a9eff", "4ad9c4", "6d8cff", "f0b429", "f5825b", "f6d365", "a8e6b9", "8a2f27", "f2a59d", "c9c9c6",
            "8e8e89", "3f9a5c", "a63d33", "4a4a4e"]

VIEW_TEXTS = [
    "需要导入配对文件", "在小主机上导出，用数据线拷到手机里", "导入配对文件", "需要重新导入",
    "保存的配对文件读不出来，请重新导入。", "未连接", "连上后，所有应用都从澳洲出口上网", "连接", "正在连接",
    "正在启动隧道…", "断开", "已连接", "所有应用都从澳洲出口上网", "出口与澳洲节点不一致，请联系管理员",
    "出口无法核验（隧道内暂无回应）", "正在重连", "正在重新连接…", "需要重新登录", "登录已失效，重新兑换邀请码后再连接",
    "需要处理", "连接没能建立", "正在断开", "正在导入", "出口", "待检测", "核验中…", "与澳洲节点一致",
    "与澳洲节点不一致", "无法核验（隧道内暂无回应）", "配对", "还没导入", "读不出来，请重新导入", "未注明导出时间",
    " 导出", "自用模式", "未配置",
]
NOTIFICATION_TEXTS = ["已连接 · 出口与澳洲节点一致", "已连接 · 正在核验出口", "已连接 · 出口无法核验",
                      "已连接 · 出口与澳洲节点不一致", "正在连接", "正在重连"]
UI_TEXTS = [
    "连接", "代理范围", "账号与配对", "更新与诊断", "关于", "开源许可", "返回", "全部应用", "手机上所有应用都从澳洲出口上网。",
    "配对文件", "导入配对文件", "重新导入", "配对文件等于钥匙。导入后，手机里原来那份可以删掉。",
    "连接中不能更换或清除配对文件，请先断开。", "建议自己设的几项", "网站读得到这几项，和澳洲出口对不上，容易被看出人不在澳洲。",
    "时区", "改成小主机所在的澳洲城市，关掉「自动设置时区」", "定位", "关掉手机定位", "浏览器语言",
    "在浏览器设置里把「英语（澳大利亚）」排到第一位", "去设置", "清除本机配对文件", "清除本机配对文件？",
    "清除后要重新导入才能连接。手机里没留原文件的话，要在小主机上重新导出。", "取消", "清除", "没能清除配对文件，请重试。",
    "读不到这个文件，请重新选择。", "配对文件没能保存，请重试。", "版本", "应用版本", "内核版本", "澳洲出口客户端", "应用编号",
    "本应用按 GNU 通用公共许可证第 3 版或任何更新的版本发布，可以自由使用、修改和再分发。拿到安装包的人，可以向给你安装包的人要完整源码。本应用不提供任何担保。",
    "许可证原文",
]

CORE_NEEDED = {
    "ui/Tiles.kt": ["enum class Tone", "enum class Glyph", "enum class Flow", "data class TileSpec("],
    "ui/PairingStatus.kt": ["sealed interface PairingStatus"],
    "ui/ExportTime.kt": ["object ExportTime", "fun format(", "fun pairingLabel(", "yyyy-MM-dd HH:mm"],
    "ui/ConnectionView.kt": ["object ConnectionView", "fun hero(", "fun message(", "fun exitRow(", "fun pairingRow(",
                             "fun modeBadge("],
    "ui/LicenseText.kt": ["object LicenseText", "fun paragraphs("],
    "ui/Notices.kt": ["fun parse("],
    "ui/ViewTexts.kt": ["object ViewTexts"],
    "exit/ExitCheckCycle.kt": ["address"],
    "tunnel/TunnelSnapshot.kt": ["val exitIp: String? = null"],
    "pairing/PairingFile.kt": ["val deviceName: String?", "val exportedAt: String?", "const val LEGACY_V1_WARNING",
                               "const val LEGACY_V2_WARNING"],
}
APP_NEEDED = {
    "ui/Tokens.kt": [],
    "ui/Theme.kt": ["isSystemInDarkTheme()"],
    "ui/Motion.kt": ["Settings.Global.ANIMATOR_DURATION_SCALE", "ContentObserver", "registerContentObserver",
                     "unregisterContentObserver", "LocalAnimationsOn"],
    "ui/StatusTile.kt": ["PathParser", "rememberInfiniteTransition", "LocalAnimationsOn.current", "sweepGradient"],
    "ui/Controls.kt": [],
    "ui/AppScreen.kt": ["BackHandler", "rememberSaveable"],
    "ui/ConnectPage.kt": ["ConnectionView.hero(", "ConnectionView.message(", "ConnectionView.exitRow(",
                          "ConnectionView.pairingRow("],
    "ui/ScopePage.kt": [],
    "ui/AccountPage.kt": ["Settings.ACTION_DATE_SETTINGS", "Settings.ACTION_LOCATION_SOURCE_SETTINGS", "Dialog(",
                          "FocusRequester", "ActivityNotFoundException"],
    "ui/UpdatePage.kt": ["BuildConfig.VERSION_NAME", "BuildConfig.KERNEL_VERSION"],
    "ui/AboutPage.kt": ["BuildConfig.APPLICATION_ID"],
    "ui/LicensesPage.kt": ["licenses/notices.json", "Notices.parse(", "LicenseText.paragraphs("],
    "ui/UiTexts.kt": ["object UiTexts"],
    "ui/AppModel.kt": ["class AppModel"],
    "ui/PreviewState.kt": ["data class PreviewState("],
    "pairing/PairingRepository.kt": ["fun clear()"],
    "MainActivity.kt": ["PreviewIntent.read(", "TunnelTexts.VPN_DENIED", "registerForActivityResult("],
    "tunnel/TunnelNotification.kt": ["ConnectionState.Reconnecting"],
    "tunnel/TunnelService.kt": ["ConnectionState.Reconnecting", "exitIp"],
    "tunnel/ExitChecker.kt": ["address"],
}
PREVIEW_KEYS = ["yc.preview.state", "yc.preview.exit", "yc.preview.ip", "yc.preview.hint", "yc.preview.message",
                "yc.preview.pairing", "yc.preview.exported", "yc.preview.tab", "yc.preview.page", "yc.preview.busy",
                "yc.preview.dialog"]
MATERIAL3_ALLOWED = {"Text", "MaterialTheme", "LocalContentColor", "LocalTextStyle", "ProvideTextStyle", "ripple"}
BANNED_IN_UI = {
    "animateContentSize": "不对布局尺寸做过渡",
    "Crossfade(": "切页签、切状态不做过渡(高频操作)",
    "AnimatedContent(": "切页签、切状态不做过渡(高频操作)",
    "AnimatedVisibility(": "出现与消失不做过渡(高频操作)",
    "animateDpAsState": "不对布局尺寸做过渡",
    "animateColorAsState": "状态换色是瞬时的,不做过渡",
    "animateFloatAsState": "动效只在状态瓦片里,经动效门",
}
FORBIDDEN_IN_APP = {
    "allowBypass": "VPN 不许放行绕过(设计正本 §7)",
    "addDisallowedApplication": "不用系统自带的按应用排除(设计正本 §8)",
    "addAllowedApplication": "不用系统自带的按应用放行(设计正本 §8)",
    "detachFd": "网卡描述符由 Kotlin 持有",
    "setHttpProxy": "不设系统 HTTP 代理",
    "SharedPreferences": "两个进程共享的设置不用 SharedPreferences",
    "DataStore": "两个进程共享的设置不用 DataStore",
    "printStackTrace": "日志只经 RedactingLog 写",
    "println(": "日志只经 RedactingLog 写",
    "kotlinx.serialization": "app 编译期看不到序列化库",
}
GRADLE_ADDED = [
    'val libboxLock = groovy.json.JsonSlurper().parse(rootProject.file("third_party/libbox.lock.json")) as Map<*, *>',
    'val kernelVersion = ((libboxLock["singbox"] as Map<*, *>)["tag"] as String).removePrefix("v")',
    'buildConfigField("String", "KERNEL_VERSION", "\\"$kernelVersion\\"")',
]
GRADLE_BASE = """plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.yuanc.client"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    defaultConfig {
        applicationId = "com.yuanc.client"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
    buildFeatures { compose = true; aidl = true; buildConfig = true }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    lint { abortOnError = true; checkReleaseBuilds = false }
}
kotlin { jvmToolchain(17) }
dependencies {
    implementation(project(":core"))
    implementation(files("../third_party/libbox/libbox.aar"))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.android)
}
"""
LICENSE_SHA256 = {
    "GPL-3.0.txt": "fc82ca8b6fdb18d4e3e85cfd8ab58d1bcd3f1b29abe782895abd91d64763f8e7",
    "Apache-2.0.txt": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
}
CJK_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*[　-〿㐀-鿿＀-￯](?:[^"\\\n]|\\.)*"')
HEX_COLOR = re.compile(r"0x[0-9A-Fa-f]{6}(?:[0-9A-Fa-f]{2})?\b|\"#[0-9A-Fa-f]{6}")
COLOR_CTOR = re.compile(r"\bColor\(\s*(?:0x|\d|red\s*=)")
NAMED_COLOR = re.compile(r"\bColor\.(?:Black|White|Red|Green|Blue|Gray|Grey|LightGray|DarkGray|Cyan|Magenta|Yellow)\b")
TEXT_UNIT = re.compile(r"\d+(?:\.\d+)?f?\s*\.\s*(?:sp|em)\b|\bTextUnit\(")
MATERIAL3_IMPORT = re.compile(r"^\s*import\s+androidx\.compose\.material3\.([A-Za-z_*][\w.*]*)", re.M)


def gradle(*tasks, capture=False):
    argv = [sys.executable, str(ROOT / "scripts" / "android" / "gradle.py"), *tasks]
    result = subprocess.run(argv, cwd=ROOT, creationflags=FLAGS, text=capture, encoding="utf-8" if capture else None,
                            errors="replace" if capture else None,
                            stdout=subprocess.PIPE if capture else None, stderr=subprocess.STDOUT if capture else None)
    print(f"gradle.py {' '.join(tasks)} 退出码 {result.returncode}", flush=True)
    return result


def read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def sources(base, suffixes=(".kt",)):
    if not base.is_dir():
        return []
    return [p for p in sorted(base.rglob("*")) if p.is_file() and p.suffix in suffixes]


def code_lines(text):
    """去掉整行注释,只留代码行(行尾注释保留,写注释别用英文双引号括中文)。"""
    keep = []
    for line in text.splitlines():
        head = line.lstrip()
        if head.startswith("//") or head.startswith("*") or head.startswith("/*"):
            continue
        keep.append(line)
    return "\n".join(keep)


def needles(base, table, label):
    bad = []
    for rel, items in table.items():
        path = base / rel
        if not path.is_file():
            bad.append(f"缺文件 {label}/{rel}")
            continue
        text = read(path)
        bad += [f"{label}/{rel} 缺「{n}」" for n in items if n not in text]
    return bad


def check_texts():
    bad = []
    view = read(CORE_UI / "ViewTexts.kt")
    bad += [f"core ui/ViewTexts.kt 缺正式文字「{t}」" for t in VIEW_TEXTS if f'"{t}"' not in view]
    tunnel_texts = read(CORE_MAIN / "tunnel" / "TunnelTexts.kt") + view
    bad += [f"通知文字「{t}」在 core 的 TunnelTexts.kt、ViewTexts.kt 里都没有" for t in NOTIFICATION_TEXTS
            if f'"{t}"' not in tunnel_texts and t not in VIEW_TEXTS]
    ui = read(UI / "UiTexts.kt")
    bad += [f"app ui/UiTexts.kt 缺正式文字「{t}」" for t in UI_TEXTS if f'"{t}"' not in ui]
    scanned = [(p, "UiTexts.kt") for p in sources(UI) + sources(DEBUG_UI) + sources(RELEASE_UI)]
    scanned += [(APP_KT / "MainActivity.kt", "UiTexts.kt")]
    scanned += [(p, "ViewTexts.kt") for p in sources(CORE_UI)]
    for path, owner in scanned:
        if path.name == owner or not path.is_file():
            continue
        hit = CJK_LITERAL.search(code_lines(read(path)))
        if hit:
            bad.append(f"{path.relative_to(ROOT).as_posix()}:中文字面量只许写在 {owner}(见到 {hit.group(0)[:30]})")
    return bad


def check_tokens():
    bad = []
    tokens = read(UI / "Tokens.kt").lower()
    for group, values in (("浅色", LIGHT_HEX), ("深色", DARK_HEX), ("灯条", SPEC_HEX)):
        bad += [f"ui/Tokens.kt 缺{group}令牌色 #{v}" for v in values if f"0xff{v}" not in tokens]
    for path in sources(UI) + sources(DEBUG_UI) + sources(RELEASE_UI) + [APP_KT / "MainActivity.kt"]:
        if path.name == "Tokens.kt" or not path.is_file():
            continue
        text = code_lines(read(path))
        rel = path.relative_to(ROOT).as_posix()
        for pattern, why in ((HEX_COLOR, "色值只许写在 ui/Tokens.kt"), (COLOR_CTOR, "颜色只许在 ui/Tokens.kt 里构造"),
                             (NAMED_COLOR, "不用系统具名颜色,一律取令牌"), (TEXT_UNIT, "字号只许写在 ui/Tokens.kt")):
            hit = pattern.search(text)
            if hit:
                bad.append(f"{rel}:{why}(见到 {hit.group(0)})")
    return bad


def check_ui_rules():
    bad = []
    files = sources(UI) + sources(DEBUG_UI) + sources(RELEASE_UI)
    for path in files:
        text = read(path)
        rel = path.relative_to(ROOT).as_posix()
        for name in MATERIAL3_IMPORT.findall(text):
            if name not in MATERIAL3_ALLOWED:
                bad.append(f"{rel}:不用 Material3 的 {name},组件照样张自己画(只许 {sorted(MATERIAL3_ALLOWED)})")
        code = code_lines(text)
        for needle, why in BANNED_IN_UI.items():
            if needle in code:
                bad.append(f"{rel}:出现「{needle}」:{why}")
        if "rememberInfiniteTransition" in code and path.name != "StatusTile.kt":
            bad.append(f"{rel}:无限动画只许在 ui/StatusTile.kt 里,经动效门")
        # 负责人 2026-12-04 否了卡片套卡片:页面里不画带边框的框;描边只留给 Controls.kt 的按钮、单选圆点、焦点框和 StatusTile.kt 的状态圆外圈
        if re.search(r"\.border\(", code) and path.name not in ("Controls.kt", "StatusTile.kt"):
            bad.append(f"{rel}:描边只许在 ui/Controls.kt、ui/StatusTile.kt 里用;页面不画带边框的卡片和框,分组靠小节标题、留白和分隔线")
    if (UI / "HomeScreen.kt").exists():
        bad.append("ui/HomeScreen.kt 应删掉,由 AppScreen 与四个页面取代")
    main_text = "\n".join(read(p) for p in sources(APP_MAIN, (".kt", ".xml")))
    if "yc.preview" in main_text:
        bad.append("src/main 里不得出现 yc.preview:调试预览只放 src/debug")
    debug = read(DEBUG_UI / "PreviewIntent.kt")
    if not debug:
        bad.append("缺 src/debug/kotlin/com/yuanc/client/ui/PreviewIntent.kt")
    bad += [f"调试预览 PreviewIntent.kt 缺键「{k}」" for k in PREVIEW_KEYS if debug and f'"{k}"' not in debug]
    release = read(RELEASE_UI / "PreviewIntent.kt")
    if not release:
        bad.append("缺 src/release/kotlin/com/yuanc/client/ui/PreviewIntent.kt")
    elif "fun read(" not in release or "yc.preview" in release or "getStringExtra" in release:
        bad.append("发行包的 PreviewIntent.read 只许直接返回 null,不读任何意图参数")
    app_text = "\n".join(read(p) for p in sources(APP_SRC, (".kt", ".xml", ".aidl")))
    for needle, why in FORBIDDEN_IN_APP.items():
        if needle in app_text:
            bad.append(f"app 源码出现「{needle}」:{why}")
    if re.search(r'"sing-box', app_text):
        bad.append("app 源码里不得有以 sing-box 开头的字符串(设计正本 §4 附加条款;开源许可页的名字从 notices.json 读)")
    for path in sources(APP_SRC, (".kt",)):
        text = read(path)
        rel = path.relative_to(ROOT).as_posix()
        in_tunnel = "/tunnel/" in path.as_posix() and "/kotlin/com/yuanc/client/tunnel/" in path.as_posix()
        if not in_tunnel and ("io.nekohasekai" in text or "go.Seq" in text or "Libbox" in text):
            bad.append(f"{rel}:连接库只许在隧道包里用")
        if not in_tunnel and "com.yuanc.client.tunnel" in text and path.name != "TunnelContract.kt":
            bad.append(f"{rel}:界面进程的代码不得引用隧道包")
        if "android.util.Log" in text and path.name != "LogcatSink.kt":
            bad.append(f"{rel}:只有 tunnel/LogcatSink.kt 能直接写安卓日志")
    return bad


def check_assets():
    bad = []
    text = read(ASSETS / "notices.json")
    if not text:
        return ["缺 android/app/src/main/assets/licenses/notices.json"]
    try:
        notices = json.loads(text)
    except json.JSONDecodeError as error:
        return [f"licenses/notices.json 不是合法 JSON:{error}"]
    names = [e.get("name") for e in notices.get("entries", [])]
    if names[:4] != ["澳洲出口客户端", "sing-box", "AndroidX 与 Jetpack Compose", "Kotlin 与 kotlinx 库"]:
        bad.append(f"notices.json 条目顺序不对:{names}")
    lock = json.loads(read(LOCK))
    kernel = lock["singbox"]["tag"].removeprefix("v")
    singbox = next((e for e in notices.get("entries", []) if e.get("name") == "sing-box"), {})
    if singbox.get("version") != kernel:
        bad.append(f"notices.json 里 sing-box 版本 {singbox.get('version')} 与锁文件 {kernel} 不一致")
    for ref in notices.get("licenses", []):
        if not (ASSETS.parent / ref.get("file", "")).is_file():
            bad.append(f"notices.json 指向的许可证原文不存在:{ref.get('file')}")
    for name, digest in LICENSE_SHA256.items():
        path = ASSETS / name
        if not path.is_file():
            bad.append(f"缺许可证原文 licenses/{name}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            bad.append(f"licenses/{name} 被改过(许可证原文一字不许动)")
    return bad


def normalized(text):
    return [line.rstrip() for line in text.strip().splitlines() if line.strip()]


def check_gradle():
    text = read(APP_GRADLE)
    bad = [f"android/app/build.gradle.kts 缺一行「{line}」" for line in GRADLE_ADDED if line not in text]
    rest = "\n".join(line for line in text.splitlines() if line.strip() not in GRADLE_ADDED)
    if normalized(rest) != normalized(GRADLE_BASE):
        bad.append("android/app/build.gradle.kts 除契约给的三行外不许改别处(依赖、版本、插件、构建选项照旧)")
    return bad


def shape():
    bad = needles(CORE_MAIN, CORE_NEEDED, "core")
    core_text = "\n".join(read(p) for p in sources(CORE_MAIN))
    if re.search(r"^\s*import\s+android\.", core_text, re.M):
        bad.append("core 源码不得引用 android.* 包")
    if "displayName" in core_text:
        bad.append("core 里 PairingFile.displayName 应拆成 deviceName 与 exportedAt,不再留 displayName")
    bad += needles(APP_KT, APP_NEEDED, "app")
    bad += check_texts()
    bad += check_tokens()
    bad += check_ui_rules()
    bad += check_assets()
    bad += check_gradle()
    guide = read(ROOT / "docs" / "开工须知-安卓.md")
    for needle in ("yc.preview.state", "animator_duration_scale"):
        if needle not in guide:
            bad.append(f"docs/开工须知-安卓.md 缺「{needle}」")
    for line in bad:
        print(line)
    print("形状核对通过" if not bad else f"共 {len(bad)} 处不符")
    return 1 if bad else 0


def core():
    shutil.rmtree(CORE_RESULTS, ignore_errors=True)
    code = gradle("--no-libbox", ":core:test").returncode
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
    print("各类条数:" + ",".join(f"{k} {v}" for k, v in sorted(per_class.items())))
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


def runtime_groups():
    result = gradle("--no-libbox", ":app:dependencies", "--configuration", "releaseRuntimeClasspath", capture=True)
    groups = set()
    for line in result.stdout.splitlines():
        hit = re.search(r"[+\\]--- ([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)", line)
        if hit and hit.group(1) != "project":
            groups.add(hit.group(1))
    if result.returncode or not groups:
        print(result.stdout[-4000:])
    return result.returncode, groups


def covers(pattern, group):
    return group.startswith(pattern[:-1]) if pattern.endswith(".*") else group == pattern


def deps():
    code, groups = runtime_groups()
    print("发行包运行时依赖分组:" + ",".join(sorted(groups)))
    return code


def merged_manifest():
    found = sorted((APP_BUILD / "intermediates" / "merged_manifest" / "debug").rglob("AndroidManifest.xml"))
    return found[0] if found else None


def check_manifest(root):
    bad = []
    permissions = {p.get(NS + "name") for p in root.findall("uses-permission")}
    if PERMISSIONS - permissions:
        bad.append(f"合并后的清单缺权限:{sorted(PERMISSIONS - permissions)}")
    extra = permissions - PERMISSIONS - PERMISSIONS_FROM_LIBRARIES
    if extra:
        bad.append(f"合并后的清单多出契约没写的权限:{sorted(extra)}")
    application = root.find("application")
    if application is None or application.get(NS + "allowBackup") != "false":
        bad.append("application 必须 allowBackup=false")
    return bad


def app():
    shutil.rmtree(APP_BUILD / "outputs", ignore_errors=True)
    shutil.rmtree(APP_BUILD / "intermediates" / "merged_manifest", ignore_errors=True)
    code = gradle(":app:lintDebug", ":app:assembleDebug", ":app:compileReleaseKotlin").returncode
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
        for asset in ("assets/licenses/notices.json", "assets/licenses/GPL-3.0.txt", "assets/licenses/Apache-2.0.txt"):
            if asset not in names:
                bad.append(f"安装包里没有 {asset}")
        for cls in (b"Lcom/yuanc/client/ui/UiTexts;", b"Lcom/yuanc/client/ui/AppModel;",
                    b"Lcom/yuanc/client/ui/PreviewIntent;", b"Lcom/yuanc/client/core/ui/ConnectionView;",
                    b"Lcom/yuanc/client/tunnel/TunnelService;"):
            if cls not in dex:
                bad.append(f"安装包的 dex 里没有 {cls.decode()}")
    manifest = merged_manifest()
    if manifest is None:
        bad.append("找不到合并后的清单 merged_manifest/debug/**/AndroidManifest.xml")
    else:
        bad += check_manifest(ET.parse(manifest).getroot())
    deps_code, groups = runtime_groups()
    notices = json.loads(read(ASSETS / "notices.json") or "{}")
    patterns = [(e.get("name"), p) for e in notices.get("entries", []) for p in e.get("groups", [])]
    print("发行包运行时依赖分组:" + ",".join(sorted(groups)))
    if deps_code or not groups:
        bad.append("没取到发行包的依赖清单")
    for group in sorted(groups):
        if not any(covers(p, group) for _, p in patterns):
            bad.append(f"依赖分组 {group} 在开源许可清单 notices.json 里没有条目")
    for name, pattern in patterns:
        if groups and not any(covers(pattern, g) for g in groups):
            bad.append(f"notices.json 条目「{name}」的分组 {pattern} 不在发行包依赖里")
    for line in bad:
        print(line)
    print("安装包核对通过" if not bad else f"安装包共 {len(bad)} 处不符")
    return code or (1 if bad else 0)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"core": core, "app": app, "shape": shape, "deps": deps}.get(command, lambda: print(__doc__) or 2)())
