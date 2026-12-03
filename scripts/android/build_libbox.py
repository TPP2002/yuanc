"""Build the pinned upstream Android libbox AAR."""

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import toolchain  # noqa: E402

FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
ABI = {"android/arm": "armeabi-v7a", "android/arm64": "arm64-v8a",
       "android/amd64": "x86_64", "android/386": "x86"}


def run(args, **kwargs):
    return subprocess.run(args, creationflags=FLAGS, check=True, **kwargs)


def find_jdk():
    home = os.environ.get("JAVA_HOME")
    java = str(Path(home) / "bin/java.exe") if home else shutil.which("java")
    javac = str(Path(home) / "bin/javac.exe") if home else shutil.which("javac")
    first = "没有"
    try:
        if not java:
            raise OSError("java missing")
        version = run([java, "--version"], capture_output=True, text=True)
        output = version.stdout + version.stderr
        first = output.splitlines()[0] if output.splitlines() else "没有"
        if "openjdk 17" not in output or not javac or not Path(javac).is_file():
            raise OSError("wrong JDK")
        if not home:
            settings = run([java, "-XshowSettings:properties", "-version"],
                           capture_output=True, text=True)
            for line in (settings.stdout + settings.stderr).splitlines():
                if line.strip().startswith("java.home ="):
                    home = line.split("=", 1)[1].strip()
                    break
        if not home:
            raise OSError("java.home missing")
        return Path(home)
    except (OSError, subprocess.SubprocessError):
        raise toolchain.ToolchainError(f"需要 OpenJDK 17(java 与 javac);现在找到的是:{first}") from None


def validate_aar(path, platforms):
    if not zipfile.is_zipfile(path):
        raise toolchain.ToolchainError(f"产物不是 zip:{path}")
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        required = ["classes.jar"]
        for target in platforms.split(","):
            if target not in ABI:
                raise toolchain.ToolchainError(f"不支持的平台:{target}")
            required.append(f"jni/{ABI[target]}/libbox.so")
        for entry in required:
            if entry not in names:
                raise toolchain.ToolchainError(f"产物缺少:{entry}")


def update_artifact(lock, path, size, sha256, update):
    previous = lock.get("artifact")
    if previous is None or previous.get("sha256") != sha256 or previous.get("size") != size:
        old = previous.get("sha256", "未记录") if previous else "未记录"
        print(f"产物哈希与锁文件不同:锁文件 {old},这次 {sha256}(gomobile 打包带时间戳,不判失败)")
    if update:
        lock["artifact"] = {"file": "libbox.aar", "size": size, "sha256": sha256,
                            "builtOn": "windows-amd64",
                            "builtAt": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
        path.write_text(json.dumps(lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def source_dir(tc, config, env):
    source = tc.root / "src" / f"sing-box-{config['tag']}"
    if not source.exists():
        source.parent.mkdir(parents=True, exist_ok=True)
        temporary = source.with_name(f"{source.name}.tmp-{os.getpid()}")
        try:
            run(["git", "clone", "--depth", "1", "--branch", config["tag"],
                 config["repo"], str(temporary)], env=env, capture_output=True, text=True)
            os.replace(temporary, source)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary, ignore_errors=True)
    actual = run(["git", "rev-parse", "HEAD"], cwd=source, env=env,
                 capture_output=True, text=True).stdout.strip()
    if actual != config["commit"]:
        raise toolchain.ToolchainError(f"源码提交号不符:应为 {config['commit']},实得 {actual}")
    status = run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=source,
                 env=env, capture_output=True, text=True).stdout
    if status.strip():
        raise toolchain.ToolchainError(f"缓存里的 sing-box 源码被改过:{source}")
    return source


def libbox_key(lock, platforms):
    config = lock["toolchain"]
    values = {"commit": lock["singbox"]["commit"], "variant": lock["singbox"]["variant"],
              "platforms": platforms, "go": config["go"]["sha256"],
              "ndk": config["ndk"]["sha256"], "platform": config["platform"]["sha256"],
              "gomobile": config["gomobile"]}
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:16]


def atomic_copy(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f"{destination.name}.tmp-{os.getpid()}")
    try:
        shutil.copyfile(source, temporary)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def ensure_aar(lock, tc, jdk, out):
    out = Path(out)
    key = libbox_key(lock, lock["singbox"]["platforms"])
    key_file = out.with_name("libbox.key")
    if out.is_file() and key_file.is_file() and key_file.read_text(encoding="utf-8") == key:
        return out
    cached = tc.root / "artifacts" / f"libbox-{key}.aar"
    if cached.is_file():
        atomic_copy(cached, out)
        key_file.write_text(key, encoding="utf-8")
    else:
        build(argparse.Namespace(platforms=None, out=str(out), update_lock=False), lock, tc, jdk)
    return out


def build(args, lock, tc, jdk):
    started = time.monotonic()
    temp = tc.root / "tmp" / str(os.getpid())
    temp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({"GOROOT": str(tc.go_root), "GOPATH": str(tc.gopath), "GOCACHE": str(tc.gocache),
                "GOTOOLCHAIN": "local", "ANDROID_HOME": str(tc.sdk_root), "JAVA_HOME": str(jdk),
                "GOTMPDIR": str(temp), "TMP": str(temp), "TEMP": str(temp)})
    env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
                "GIT_CONFIG_VALUE_0": (tc.root / "src" / f"sing-box-{lock['singbox']['tag']}").as_posix()})
    for name in ("ANDROID_SDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK"):
        env.pop(name, None)
    env["PATH"] = os.pathsep.join([str(tc.go_root / "bin"), str(tc.gopath / "bin"),
                                  str(jdk / "bin"), env.get("PATH", "")])
    go = str(tc.go_root / "bin" / "go.exe")
    try:
        with toolchain.file_lock(tc.root / ".build.lock", timeout=3600):
            source = source_dir(tc, lock["singbox"], env)
            version = run([go, "list", "-m", "-f", "{{.Version}}", "github.com/sagernet/gomobile"],
                          cwd=source, env=env, capture_output=True, text=True).stdout.strip()
            expected = lock["toolchain"]["gomobile"]
            if version != expected:
                raise toolchain.ToolchainError(f"源码要的 gomobile 版本是 {version},锁文件写的是 {expected}")
            binary = tc.gopath / "bin"
            stamp = binary / ".gomobile-version"
            if (not (binary / "gomobile.exe").is_file() or not (binary / "gobind.exe").is_file()
                    or not stamp.is_file() or stamp.read_text(encoding="utf-8") != expected):
                run([go, "install", f"github.com/sagernet/gomobile/cmd/gomobile@{expected}",
                     f"github.com/sagernet/gomobile/cmd/gobind@{expected}"], cwd=source, env=env,
                    capture_output=True, text=True)
                stamp.write_text(expected, encoding="utf-8")
            for old in source.glob("*.aar"):
                old.unlink()
            logs = tc.root / "logs"
            logs.mkdir(parents=True, exist_ok=True)
            log = logs / f"build-{dt.datetime.now(dt.UTC):%Y%m%dT%H%M%SZ}-{os.getpid()}.log"
            print(log, flush=True)
            platforms = args.platforms or lock["singbox"]["platforms"]
            with log.open("w", encoding="utf-8") as output:
                result = subprocess.run([go, "run", "./cmd/internal/build_libbox", "-target", "android",
                                         "-platform", platforms], cwd=source, env=env, stdout=output,
                                        stderr=subprocess.STDOUT, creationflags=FLAGS, check=False)
            if result.returncode:
                print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-60:]))
                raise toolchain.ToolchainError("连接库编译失败")
            artifact = source / lock["singbox"]["variant"]
            validate_aar(artifact, platforms)
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            temporary = out.with_name(f"{out.name}.tmp-{os.getpid()}")
            try:
                shutil.copyfile(artifact, temporary)
                os.replace(temporary, out)
            finally:
                temporary.unlink(missing_ok=True)
            for name in ("libbox.aar", "libbox-legacy.aar"):
                (source / name).unlink(missing_ok=True)
            size, sha = out.stat().st_size, toolchain.sha256_file(out)
            update_artifact(lock, toolchain.LOCK_PATH, size, sha, args.update_lock)
            key = libbox_key(lock, platforms)
            atomic_copy(out, tc.root / "artifacts" / f"libbox-{key}.aar")
            out.with_name("libbox.key").write_text(key, encoding="utf-8")
            print(f"连接库已编好:{out},{size} 字节,sha256={sha},用时 {time.monotonic() - started:.0f} 秒")
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--platforms")
    parser.add_argument("--out", default=str(toolchain.ROOT / "android/third_party/libbox/libbox.aar"))
    parser.add_argument("--update-lock", action="store_true")
    args = parser.parse_args()
    if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
        print("目前只支持在 Windows x86_64 上编安卓连接库")
        return 2
    try:
        jdk = find_jdk()
        lock = toolchain.load_lock()
        tc = toolchain.ensure(lock)
        build(args, lock, tc, jdk)
        return 0
    except subprocess.CalledProcessError as error:
        print(error)
        if error.stdout:
            print(error.stdout)
        if error.stderr:
            print(error.stderr)
        return 1
    except (toolchain.ToolchainError, OSError, ValueError, KeyError,
            zipfile.BadZipFile, subprocess.SubprocessError) as error:
        print(error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
