"""验收脚本:安卓 App 模块编得出安装包,导入配对文件并加密保存(ANDROID-CONNECT-1203 第一单 yc-android-app-1204)。
用法:python -I <本文件> core|app|shape
  core   清掉旧结果,经 scripts/android/gradle.py --no-libbox 跑 core 单测并判结果
  app    清掉旧产物,经 scripts/android/gradle.py 跑 App 规范检查与编调试包,再核安装包和合并后的清单
  shape  静态核对:工具链锁、构建脚本、工程配置、检查流程、界面文字、进程隔离
调度台可能把每条验收派到不同机器,所以跑和判放在同一条里。
"""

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

MIN_CORE_TESTS = 110
# 每个新测试类至少这么多条(参数化的每组数据各算一条)。
CLASS_MIN = {
    "RedactingLogTests": 6,
    "PairingSessionSourceTests": 3,
    "PairingStoreTests": 6,
    "PairingTextTests": 4,
    "ExitTraceTests": 6,
    "ExitCheckCycleTests": 8,
    "ConnectionStateTests": 1,
}
ABIS = {"arm64-v8a", "armeabi-v7a", "x86_64"}
BUILD_TOOLS = {
    "version": "35.0.0",
    "url": "https://dl.google.com/android/repository/build-tools_r35_windows.zip",
    "size": 59878107,
    "sha256": "5753c679a1b90bcf6fbc9945a2ce39dfb9e74f1df0831a1e1866ae5b594326f0",
    "dir": "sdk/build-tools/35.0.0",
}

CORE_MAIN = ANDROID / "core" / "src" / "main" / "kotlin" / "com" / "yuanc" / "client" / "core"
CORE_NEEDED = {
    "logging/RedactingLog.kt": ["fun interface LogSink", "object NullLogSink", "class RedactingLog(",
                                "fun registerSecret(", "[已隐藏]"],
    "net/Ipv4.kt": ["object Ipv4", "fun isCanonical(value: String): Boolean"],
    "pairing/PairingFile.kt": ["fun registerSecrets(log: RedactingLog)", "Ipv4.isCanonical("],
    "pairing/PairingText.kt": ["object PairingText", "fun decode(bytes: ByteArray): String", "65536"],
    "session/AuthModels.kt": ["enum class AuthResult", "class AuthResponse", "data class SessionResponse"],
    "session/SessionSource.kt": ["interface SessionSource", "suspend fun getSession(): AuthResponse<SessionResponse>"],
    "session/PairingSessionSource.kt": ["class PairingSessionSource(", "自用模式", "Instant.MAX"],
    "storage/BytesCipher.kt": ["interface BytesCipher"],
    "storage/PairingStore.kt": ["class PairingStore(", "class StoredPairingUnreadableException",
                                "ATOMIC_MOVE", "pairing.bin"],
    "exit/ExitTrace.kt": ["data class ExitProbeResult(", "object ExitTrace",
                          "fun parse(body: String): ExitProbeResult?", "Ipv4.isCanonical("],
    "exit/ExitStatus.kt": ["enum class ExitStatus"],
    "exit/ExitTexts.kt": ["object ExitTexts"],
    "exit/ExitCheckCycle.kt": ["class ExitCheckCycle(", "fun start(): Long", "fun probeStarting()",
                               "fun onResult(result: ExitProbeResult?): Long", "fun stop()"],
    "state/ConnectionState.kt": ["enum class ConnectionState"],
}
CORE_TEXTS = [
    "连不到澳洲出口，现在可能上不了网。小主机换过地址的话，在小主机上重新导出配对文件再导入。",
    "出口地址与澳洲节点不一致，连接没有断开，请联系管理员。",
    "保存的配对文件读不出来，请重新导入。",
    "未连接", "连接中", "已连接", "重连中", "需重新登录", "需人工处理",
    "未检测", "核验中", "与澳洲节点一致", "不一致", "无法核验",
]
APP_MAIN = ANDROID / "app" / "src" / "main"
APP_KT = APP_MAIN / "kotlin" / "com" / "yuanc" / "client"
APP_NEEDED = {
    "MainActivity.kt": ["class MainActivity", "ComponentActivity", "setContent"],
    "ui/Theme.kt": ["fun YcTheme(", "isSystemInDarkTheme"],
    "ui/HomeScreen.kt": ["fun HomeScreen(", "OpenDocument"],
    "ui/UiTexts.kt": ["object UiTexts"],
    "pairing/PairingRepository.kt": ["class PairingRepository(", "PairingStore(", "PairingText.decode(",
                                     "PairingFile.parse("],
    "storage/KeystoreCipher.kt": ["class KeystoreCipher", "BytesCipher", "AndroidKeyStore", "AES/GCM/NoPadding",
                                  "setUserAuthenticationRequired(false)", "setUnlockedDeviceRequired(false)",
                                  "yc-pairing-v1"],
}
APP_TEXTS = [
    "配对文件", "导入配对文件", "重新导入", "还没有导入", "已导入：",
    "配对文件等于钥匙。导入后，手机里原来那份可以删掉。",
    "读不到这个文件，请重新选择。", "配对文件没能保存，请重试。",
]
TOML_PINS = ['agp = "8.7.3"', 'kotlin = "2.1.0"', 'kotlinx-coroutines = "1.9.0"', 'compose-bom = "2024.12.01"',
             'activity-compose = "1.9.3"', 'androidx-core = "1.15.0"']
APP_GRADLE = ['namespace = "com.yuanc.client"', 'applicationId = "com.yuanc.client"', "compileSdk = 35",
              'buildToolsVersion = "35.0.0"', "minSdk = 30", "targetSdk = 35", "libbox.aar",
              '"arm64-v8a"', '"armeabi-v7a"', '"x86_64"', "abortOnError = true", 'project(":core")']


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
        abis = {n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2}
        if abis != ABIS:
            bad.append(f"安装包里的处理器种类应为 {sorted(ABIS)},实为 {sorted(abis)}")
        bad += [f"安装包缺 lib/{abi}/libbox.so" for abi in sorted(ABIS) if f"lib/{abi}/libbox.so" not in names]
        if "classes.dex" not in names:
            bad.append("安装包缺 classes.dex")
    manifest = merged_manifest()
    if manifest is None:
        bad.append("找不到合并后的清单 merged_manifest/debug/**/AndroidManifest.xml")
    else:
        root = ET.parse(manifest).getroot()
        if root.get("package") != "com.yuanc.client":
            bad.append(f"应用编号应为 com.yuanc.client,实为 {root.get('package')}")
        sdk = root.find("uses-sdk")
        if sdk is None or sdk.get(NS + "minSdkVersion") != "30" or sdk.get(NS + "targetSdkVersion") != "35":
            bad.append("合并后的清单里 minSdkVersion 应为 30、targetSdkVersion 应为 35")
        application = root.find("application")
        if application is None or application.get(NS + "allowBackup") != "false":
            bad.append("application 必须 allowBackup=false")
        launcher = False
        for activity in (application.findall("activity") if application is not None else []):
            if activity.get(NS + "name") != "com.yuanc.client.MainActivity":
                continue
            for intent in activity.findall("intent-filter"):
                actions = {a.get(NS + "name") for a in intent.findall("action")}
                categories = {c.get(NS + "name") for c in intent.findall("category")}
                if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                    launcher = activity.get(NS + "exported") == "true"
        if not launcher:
            bad.append("com.yuanc.client.MainActivity 要是导出的启动入口(MAIN + LAUNCHER)")
    for line in bad:
        print(line)
    print("安装包核对通过" if not bad else f"安装包共 {len(bad)} 处不符")
    return code or (1 if bad else 0)


def read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def needles(base, table, label):
    bad = []
    for rel, items in table.items():
        path = base / rel
        text = read(path)
        if not text:
            bad.append(f"缺文件 {label}/{rel}")
            continue
        bad += [f"{label}/{rel} 缺「{n}」" for n in items if n not in text]
    return bad


def tree_text(base, suffixes):
    if not base.is_dir():
        return ""
    return "\n".join(read(p) for p in sorted(base.rglob("*")) if p.is_file() and p.suffix in suffixes)


def shape():
    bad = []
    lock = json.loads(read(ANDROID / "third_party" / "libbox.lock.json") or "{}")
    if lock.get("toolchain", {}).get("buildTools") != BUILD_TOOLS:
        bad.append("锁文件 toolchain.buildTools 与契约给的版本、地址、大小、sha256、目录不一致")
    scripts = ROOT / "scripts" / "android"
    if '"buildTools"' not in read(scripts / "toolchain.py") and "'buildTools'" not in read(scripts / "toolchain.py"):
        bad.append("toolchain.py 没有装构建工具(buildTools)")
    if "safe.directory" not in read(scripts / "build_libbox.py"):
        bad.append("build_libbox.py 没给 git 设 safe.directory(检查机服务账户读不了别人建的源码目录)")
    gradle_py = read(scripts / "gradle.py")
    for needle in ("CREATE_NO_WINDOW", "creationflags", "ANDROID_SDK_ROOT", "ANDROID_HOME", "--no-libbox",
                   "gradlew.bat", "--no-daemon"):
        if needle not in gradle_py:
            bad.append(f"scripts/android/gradle.py 缺「{needle}」")
    settings = read(ANDROID / "settings.gradle.kts")
    if 'include(":core")' not in settings or 'include(":app")' not in settings:
        bad.append('settings.gradle.kts 要 include(":core") 和 include(":app")')
    toml = read(ANDROID / "gradle" / "libs.versions.toml")
    bad += [f"libs.versions.toml 缺 {pin}" for pin in TOML_PINS if pin not in toml]
    if re.search(r'=\s*"[^"\n]*\+[^"\n]*"', toml) or "latest." in toml:
        bad.append("android/gradle/libs.versions.toml 有不固定的版本写法")
    gradle_files = [ANDROID / "build.gradle.kts", ANDROID / "settings.gradle.kts",
                    ANDROID / "core" / "build.gradle.kts", ANDROID / "app" / "build.gradle.kts"]
    for path in gradle_files:
        text = read(path)
        if re.search(r'"[\w.\-]+:[\w.\-]+:[^"\s]*\+[^"\s]*"', text) or "latest." in text:
            bad.append(f"{path.relative_to(ROOT).as_posix()} 有不固定的版本写法")
    props = read(ANDROID / "gradle.properties")
    for needle in ("android.useAndroidX=true", "kotlin.compiler.execution.strategy=in-process",
                   "org.gradle.daemon=false"):
        if needle not in props:
            bad.append(f"android/gradle.properties 缺 {needle}")
    app_gradle = read(ANDROID / "app" / "build.gradle.kts")
    bad += [f"android/app/build.gradle.kts 缺「{n}」" for n in APP_GRADLE if n not in app_gradle]
    core_gradle = read(ANDROID / "core" / "build.gradle.kts")
    if "com.android" in core_gradle:
        bad.append("core 必须是纯 JVM 模块,不得引用安卓插件")
    if "kotlinx-coroutines" not in core_gradle and "kotlinx.coroutines" not in core_gradle:
        bad.append("core 要依赖 kotlinx-coroutines-core(会话来源是挂起函数)")
    bad += needles(CORE_MAIN, CORE_NEEDED, "core")
    core_text = tree_text(CORE_MAIN, {".kt"})
    bad += [f"core 源码里没有正式文字「{t}」" for t in CORE_TEXTS if t not in core_text]
    if re.search(r"^\s*import\s+android\.", core_text, re.M):
        bad.append("core 源码不得引用 android.* 包")
    bad += needles(APP_KT, APP_NEEDED, "app")
    app_text = tree_text(APP_MAIN, {".kt", ".xml"})
    bad += [f"app 源码里没有正式文字「{t}」" for t in APP_TEXTS if t not in app_text]
    if "io.nekohasekai" in app_text or "go.Seq" in app_text or "Libbox" in app_text:
        bad.append("本单 app 源码不得碰连接库的任何类(隧道进程在下一单)")
    manifest = read(APP_MAIN / "AndroidManifest.xml")
    if 'android:allowBackup="false"' not in manifest or "android:dataExtractionRules" not in manifest:
        bad.append("源清单要 allowBackup=false 并带 dataExtractionRules")
    if "android:debuggable" in manifest:
        bad.append("源清单不得写 android:debuggable")
    if "<service" in manifest or "uses-permission" in manifest:
        bad.append("本单不声明服务和权限(隧道与权限在下一单)")
    strings = read(APP_MAIN / "res" / "values" / "strings.xml")
    if '<string name="app_name">澳洲出口</string>' not in strings:
        bad.append('res/values/strings.xml 要有 <string name="app_name">澳洲出口</string>')
    workflow = read(ROOT / ".github" / "workflows" / "android.yml")
    for needle in ("scripts/android/gradle.py --no-libbox :core:test", ":app:lintDebug", ":app:assembleDebug",
                   "'scripts/android/**'", "windows-latest", "android/app/build/reports"):
        if needle not in workflow:
            bad.append(f"android.yml 缺「{needle}」")
    if "gradlew" in workflow:
        bad.append("android.yml 不得再直接调 gradlew,一律经 scripts/android/gradle.py")
    if "scripts/android/gradle.py" not in read(ROOT / "docs" / "开工须知-安卓.md"):
        bad.append("docs/开工须知-安卓.md 没写编 App 的命令")
    if "编调试包" not in read(ROOT / "docs" / "开工须知.md"):
        bad.append("docs/开工须知.md §5.1 安卓检查那一条没改成两个作业")
    for line in bad:
        print(line)
    print("形状核对通过" if not bad else f"共 {len(bad)} 处不符")
    return 1 if bad else 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"core": core, "app": app, "shape": shape}.get(command, lambda: print(__doc__) or 2)())
