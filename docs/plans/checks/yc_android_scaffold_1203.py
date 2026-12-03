"""验收脚本:安卓工程骨架与 core 模块(ANDROID-SCAFFOLD-1203)。
用法:python <本文件> test|results|shape
  test     清掉旧结果,跑 core 单测,再按 results 判结果(调度台可能把每条验收派到不同机器,所以跑和判放在同一条里)
  results  读 android/core/build/test-results/test 下的 JUnit 结果:用例数不少于 80,失败、出错、跳过都是 0
  shape    核对模块形状:core 是纯 JVM 模块、测试读节点安卓黄金样本、包名与公开入口在位
"""

import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ANDROID = ROOT / "android"
RESULTS = ANDROID / "core" / "build" / "test-results" / "test"
MIN_TESTS = 80

# 源码里必须出现的公开入口(包名 + 声明)。
NEEDED = {
    "src/main/kotlin/com/yuanc/client/core/pairing/PairingFile.kt": [
        "package com.yuanc.client.core.pairing",
        "class PairingFile",
        "fun parse(json: String): PairingFile",
    ],
    "src/main/kotlin/com/yuanc/client/core/pairing/NodeInfo.kt": [
        "package com.yuanc.client.core.pairing",
        "data class NodeInfo(",
    ],
    "src/main/kotlin/com/yuanc/client/core/pairing/PairingFormatException.kt": [
        "class PairingFormatException(",
    ],
    "src/main/kotlin/com/yuanc/client/core/render/AndroidConfigRenderer.kt": [
        "package com.yuanc.client.core.render",
        "object AndroidConfigRenderer",
        "fun render(node: NodeInfo): JsonObject",
    ],
}


def results():
    files = sorted(RESULTS.glob("TEST-*.xml"))
    if not files:
        print(f"没有测试结果:{RESULTS}")
        return 1
    total = failures = errors = skipped = 0
    for path in files:
        suite = ET.parse(path).getroot()
        total += int(suite.get("tests", "0"))
        failures += int(suite.get("failures", "0"))
        errors += int(suite.get("errors", "0"))
        skipped += int(suite.get("skipped", "0"))
    print(f"用例 {total},失败 {failures},出错 {errors},跳过 {skipped}")
    if total < MIN_TESTS:
        print(f"用例数少于 {MIN_TESTS}:电脑版两份配对测试的用例要逐条移植")
        return 1
    return 0 if failures == errors == skipped == 0 else 1


def test():
    shutil.rmtree(RESULTS, ignore_errors=True)
    windows = os.name == "nt"
    wrapper = ANDROID / ("gradlew.bat" if windows else "gradlew")
    argv = [str(wrapper), "--project-dir", str(ANDROID), "--no-daemon", "--console=plain", ":core:test"]
    if windows:
        argv = ["cmd", "/c", *argv]
    flags = subprocess.CREATE_NO_WINDOW if windows else 0
    code = subprocess.run(argv, cwd=ROOT, creationflags=flags).returncode
    print(f"core 单测退出码 {code}")
    verdict = results()
    return code or verdict


def shape():
    bad = []
    core = ANDROID / "core"
    for rel, needles in NEEDED.items():
        path = core / rel
        if not path.is_file():
            bad.append(f"缺文件 android/core/{rel}")
            continue
        text = path.read_text(encoding="utf-8")
        bad += [f"android/core/{rel} 缺「{n}」" for n in needles if n not in text]
    build = core / "build.gradle.kts"
    if not build.is_file():
        bad.append("缺 android/core/build.gradle.kts")
    else:
        text = build.read_text(encoding="utf-8")
        if "com.android" in text:
            bad.append("core 必须是纯 JVM 模块,不得引用安卓插件")
        if "yc.repoRoot" not in text:
            bad.append("core 测试任务要把仓库根传给测试(系统属性 yc.repoRoot)")
    tests = "\n".join(p.read_text(encoding="utf-8") for p in (core / "src" / "test").rglob("*.kt"))
    for needle in ("client-android.json", "inputs.json", "PairingFile.parse"):
        if needle not in tests:
            bad.append(f"测试里没有用到「{needle}」")
    settings = ANDROID / "settings.gradle.kts"
    if not settings.is_file() or 'include(":core")' not in settings.read_text(encoding="utf-8"):
        bad.append('android/settings.gradle.kts 要 include(":core")')
    for line in bad:
        print(line)
    print("形状核对通过" if not bad else f"共 {len(bad)} 处不符")
    return 1 if bad else 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"test": test, "results": results, "shape": shape}.get(command, lambda: print(__doc__) or 2)())
