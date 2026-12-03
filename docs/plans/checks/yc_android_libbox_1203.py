"""验收脚本:安卓连接库构建脚本(ANDROID-LIBBOX-1203)。
用法:python -I <本文件> build|lock|nowindow
  build     跑 scripts/android/build_libbox.py(不改锁文件),再核产物、忽略规则、缓存里的残留与锁文件
            (跑和判放在同一条里:调度台可能把每条验收派到不同机器)
  lock      只核锁文件:钉的版本与校验值一字不差、产物一节已填、没写机器名
  nowindow  scripts/android/ 下每个 subprocess 调用都带 creationflags,且不用 os.system 这类会弹窗的调用
"""

import ast
import io
import json
import os
import re
import socket
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LOCK = ROOT / "android" / "third_party" / "libbox.lock.json"
AAR = ROOT / "android" / "third_party" / "libbox" / "libbox.aar"
SCRIPTS = ROOT / "scripts" / "android"
NOWIN = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

SINGBOX = {
    "repo": "https://github.com/SagerNet/sing-box.git",
    "tag": "v1.14.7",
    "commit": "36c518d82febfc36a2ce65ab5557ab14948e9afa",
    "variant": "libbox-legacy.aar",
    "platforms": "android/arm,android/arm64,android/amd64",
}
TOOLCHAIN = {
    "go": {
        "version": "1.26.11",
        "url": "https://go.dev/dl/go1.26.11.windows-amd64.zip",
        "size": 75074581,
        "sha256": "71ae086f0137e665f855a811cc119152b6a783e0bbc1b906e709f46d80141eb0",
        "dir": "go/1.26.11",
    },
    "ndk": {
        "version": "28.0.13004108",
        "url": "https://dl.google.com/android/repository/android-ndk-r28-windows.zip",
        "size": 748943210,
        "sha256": "a561d7f0e2f2271fe387d0e8ea2a32afd52cfae257bcb487c860633fbebaec25",
        "dir": "sdk/ndk/28.0.13004108",
    },
    "platform": {
        "version": "35",
        "url": "https://dl.google.com/android/repository/platform-35_r02.zip",
        "size": 64273788,
        "sha256": "0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0",
        "dir": "sdk/platforms/android-35",
    },
    "sdkLicense": "24333f8a63b6825ea9c5514f83c2829b004d1fee",
    "gomobile": "v0.1.12",
    "jdk": "openjdk 17",
}
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
SPAWNERS = {"run", "Popen", "call", "check_call", "check_output"}
FORBIDDEN_OS = {"system", "popen", "startfile", "spawnl", "spawnv", "execv", "execl"}


def lock():
    bad = []
    if not LOCK.is_file():
        print(f"缺锁文件 {LOCK.relative_to(ROOT)}")
        return 1
    text = LOCK.read_text(encoding="utf-8")
    data = json.loads(text)
    if data.get("singbox") != SINGBOX:
        bad.append(f"singbox 一节与契约不符:{data.get('singbox')}")
    if data.get("toolchain") != TOOLCHAIN:
        bad.append(f"toolchain 一节与契约不符:{data.get('toolchain')}")
    art = data.get("artifact")
    if not isinstance(art, dict):
        bad.append("artifact 一节没填:要用 build_libbox.py --update-lock 编一次写进去")
    else:
        if set(art) != {"file", "size", "sha256", "builtOn", "builtAt"}:
            bad.append(f"artifact 的键应为 file、size、sha256、builtOn、builtAt:{sorted(art)}")
        if art.get("file") != "libbox.aar":
            bad.append("artifact.file 应为 libbox.aar")
        if not isinstance(art.get("size"), int) or art["size"] < 50_000_000:
            bad.append(f"artifact.size 不像真产物:{art.get('size')}")
        if not re.fullmatch(r"[0-9a-f]{64}", str(art.get("sha256"))):
            bad.append("artifact.sha256 应为 64 位小写十六进制")
        if art.get("builtOn") != "windows-amd64":
            bad.append("artifact.builtOn 应为 windows-amd64")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(art.get("builtAt"))):
            bad.append("artifact.builtAt 应为 UTC 时间,形如 2026-12-03T08:00:00Z")
    host = socket.gethostname().lower()
    if host and host in text.lower():
        bad.append("锁文件里出现了本机机器名:锁文件会随源码包发出去,不许写机器名")
    for line in bad:
        print(line)
    print("锁文件核对通过" if not bad else f"锁文件共 {len(bad)} 处不符")
    return 1 if bad else 0


def cache_root():
    env = os.environ.get("YC_ANDROID_TOOLCHAIN")
    return Path(env) if env else Path("C:/yc-tc")


def build():
    argv = [sys.executable, "-I", str(SCRIPTS / "build_libbox.py")]
    code = subprocess.run(argv, cwd=ROOT, creationflags=NOWIN).returncode
    print(f"build_libbox.py 退出码 {code}")
    if code:
        return 1
    bad = []
    if not AAR.is_file():
        print(f"缺产物 {AAR.relative_to(ROOT)}")
        return 1
    with zipfile.ZipFile(AAR) as aar:
        names = set(aar.namelist())
        if "classes.jar" not in names:
            bad.append("产物里没有 classes.jar")
        else:
            jar = zipfile.ZipFile(io.BytesIO(aar.read("classes.jar")))
            if "io/nekohasekai/libbox/Libbox.class" not in jar.namelist():
                bad.append("classes.jar 里没有 io/nekohasekai/libbox/Libbox.class")
        for abi in ABIS:
            so = f"jni/{abi}/libbox.so"
            if so not in names:
                bad.append(f"产物里没有 {so}")
            elif b"sagernet/cronet-go" in aar.read(so):
                bad.append(f"{so} 带了 naive 出站的预编译网络库:应取上游的 libbox-legacy.aar")
    tracked = subprocess.run(
        ["git", "ls-files", "android/third_party/libbox"],
        cwd=ROOT, capture_output=True, text=True, creationflags=NOWIN,
    ).stdout.strip()
    if tracked:
        bad.append(f"产物目录不许入库:{tracked}")
    ignored = subprocess.run(
        ["git", "check-ignore", "-q", "android/third_party/libbox/libbox.aar"],
        cwd=ROOT, creationflags=NOWIN,
    ).returncode
    if ignored != 0:
        bad.append("android/third_party/libbox/libbox.aar 没被忽略")
    src = cache_root() / "src" / f"sing-box-{SINGBOX['tag']}"
    leftovers = sorted(p.name for p in src.glob("*.aar")) if src.is_dir() else []
    if leftovers:
        bad.append(f"缓存源码目录里留下了产物:{leftovers}(编完要删掉,免得下次误用)")
    for line in bad:
        print(line)
    print("产物核对通过" if not bad else f"产物共 {len(bad)} 处不符")
    return max(1 if bad else 0, lock())


def nowindow():
    bad = []
    files = sorted(SCRIPTS.rglob("*.py"))
    if not files:
        print("scripts/android/ 下没有脚本")
        return 1
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            owner = node.func.value
            name = node.func.attr
            if not isinstance(owner, ast.Name):
                continue
            flagged = any(k.arg == "creationflags" for k in node.keywords)
            if owner.id == "subprocess" and name in SPAWNERS and not flagged:
                bad.append(f"{rel}:{node.lineno} subprocess.{name} 没带 creationflags")
            if owner.id == "os" and name in FORBIDDEN_OS:
                bad.append(f"{rel}:{node.lineno} 不许用 os.{name}(会弹窗,改用 subprocess 并带 creationflags)")
    for line in bad:
        print(line)
    print(f"共查 {len(files)} 个文件," + ("没有弹窗调用" if not bad else f"{len(bad)} 处不符"))
    return 1 if bad else 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"build": build, "lock": lock, "nowindow": nowindow}.get(
        command, lambda: print(__doc__) or 2)())
