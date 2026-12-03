"""Prepare the pinned Android build toolchain."""

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
import time
import urllib.request
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = ROOT / "android/third_party/libbox.lock.json"


class ToolchainError(Exception):
    pass


@dataclass
class Toolchain:
    root: Path
    go_root: Path
    sdk_root: Path
    ndk_root: Path
    platform_dir: Path
    build_tools: Path
    gopath: Path
    gocache: Path


def cache_root():
    return Path(os.environ.get("YC_ANDROID_TOOLCHAIN") or r"C:\yc-tc")


def load_lock(path=None):
    return json.loads(Path(path or LOCK_PATH).read_text(encoding="utf-8"))


def sha256_file(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def fetch(url, size, sha256, dest):
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size == size and sha256_file(dest) == sha256:
        return
    part = dest.with_name(f"{dest.name}.part-{os.getpid()}")
    try:
        for attempt in range(3):
            try:
                with urllib.request.urlopen(url, timeout=60) as response, part.open("wb") as output:
                    shutil.copyfileobj(response, output)
                break
            except (OSError, TimeoutError):
                if attempt == 2:
                    raise
        actual_size = part.stat().st_size
        if actual_size != size:
            raise ToolchainError(f"校验不符:{dest.name} 应为 {size},实得 {actual_size}")
        actual = sha256_file(part)
        if actual != sha256:
            raise ToolchainError(f"校验不符:{dest.name} 应为 {sha256},实得 {actual}")
        os.replace(part, dest)
    finally:
        part.unlink(missing_ok=True)


def unpack(zip_path, dest, marker):
    dest = Path(dest)
    if dest.is_dir() and marker(dest):
        return
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    temporary = dest.with_name(f"{dest.name}.tmp-{os.getpid()}")
    if temporary.exists():
        shutil.rmtree(temporary)
    temporary.mkdir()
    try:
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(temporary)
        entries = list(temporary.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            os.replace(entries[0], dest)
        else:
            os.replace(temporary, dest)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def component_marker(kind, version):
    def marker(path):
        try:
            if kind == "go":
                return (path / "VERSION").read_text(encoding="utf-8").splitlines()[0] == "go" + version
            text = (path / "source.properties").read_text(encoding="utf-8")
            key = "Pkg.Revision" if kind in ("ndk", "buildTools") else "AndroidVersion.ApiLevel"
            matched = re.search(rf"^\s*{re.escape(key)}\s*=\s*{re.escape(version)}\s*$", text, re.M)
            return bool(matched) and (kind != "platform" or (path / "android.jar").is_file())
        except (OSError, IndexError, UnicodeError):
            return False

    return marker


def write_license(sdk_root, license_hash):
    path = sdk_root / "licenses/android-sdk-license"
    data = b"\n" + license_hash.encode("ascii")
    if not path.is_file() or path.read_bytes() != data:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


@contextlib.contextmanager
def file_lock(path, timeout=1800):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        if stream.seek(0, os.SEEK_END) == 0:
            stream.write(b"\0")
            stream.flush()
        start = time.monotonic()
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    stream.seek(0)
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() - start >= timeout:
                    minutes = timeout // 60
                    raise ToolchainError(f"另一个进程占着工具链锁超过 {minutes} 分钟:{path}") from None
                time.sleep(min(1, max(0, timeout - (time.monotonic() - start))))
        try:
            yield
        finally:
            if os.name == "nt":
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def ensure(lock):
    root = cache_root()
    root.mkdir(parents=True, exist_ok=True)
    config = lock["toolchain"]
    with file_lock(root / ".toolchain.lock"):
        for name in ("go", "ndk", "platform", "buildTools"):
            item = config[name]
            dest = root / item["dir"]
            marker = component_marker(name, item["version"])
            if not marker(dest):
                if shutil.disk_usage(root).free < 6 * 1024**3:
                    raise ToolchainError(f"{root.anchor or root} 剩余空间不足 6 GiB,工具链放不下")
                archive = root / "downloads" / Path(urlsplit(item["url"]).path).name
                fetch(item["url"], item["size"], item["sha256"], archive)
                unpack(archive, dest, marker)
                if not marker(dest):
                    raise ToolchainError(f"工具链内容不符:{dest}")
        sdk_root = root / "sdk"
        write_license(sdk_root, config["sdkLicense"])
        gopath, gocache = root / "gopath", root / "gocache"
        gopath.mkdir(parents=True, exist_ok=True)
        gocache.mkdir(parents=True, exist_ok=True)
        return Toolchain(root, root / config["go"]["dir"], sdk_root,
                         root / config["ndk"]["dir"], root / config["platform"]["dir"],
                         root / config["buildTools"]["dir"],
                         gopath, gocache)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["ensure"])
    parser.parse_args()
    try:
        print(json.dumps(asdict(ensure(load_lock())), default=str, ensure_ascii=False))
        return 0
    except (ToolchainError, OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
