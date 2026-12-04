"""Run Android Gradle tasks with the pinned toolchain."""

import os
import platform
import subprocess
import sys

import build_libbox
import toolchain


def gradle_env(base_env, tc, jdk):
    env = base_env.copy()
    for name in ("ANDROID_SDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK"):
        env.pop(name, None)
    env.update(ANDROID_HOME=str(tc.sdk_root), JAVA_HOME=str(jdk))
    return env


def main():
    if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
        print("目前只支持在 Windows x86_64 上编安卓 App")
        return 2
    args = sys.argv[1:]
    no_libbox = "--no-libbox" in args
    args = [arg for arg in args if arg != "--no-libbox"]
    try:
        jdk = build_libbox.find_jdk()
        lock = toolchain.load_lock()
        tc = toolchain.ensure(lock)
        if not no_libbox:
            build_libbox.ensure_aar(lock, tc, jdk, toolchain.ROOT / "android/third_party/libbox/libbox.aar")
        print(f"安卓构建:SDK {tc.sdk_root},JDK {jdk},连接库 {'跳过' if no_libbox else '已就绪'}", flush=True)
        # 隐藏窗口的子进程不会自动继承输出口;不显式交给它,Gradle 的输出(含报错)在检查机和调度台日志里全丢
        return subprocess.run(
            ["cmd", "/c", str(toolchain.ROOT / "android/gradlew.bat"), "--project-dir",
             str(toolchain.ROOT / "android"), "--no-daemon", "--console=plain", *args],
            cwd=toolchain.ROOT, env=gradle_env(os.environ, tc, jdk), stdout=sys.stdout, stderr=sys.stderr,
            creationflags=subprocess.CREATE_NO_WINDOW, check=False,
        ).returncode
    except (toolchain.ToolchainError, OSError, subprocess.SubprocessError) as error:
        print(error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
