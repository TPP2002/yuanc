"""工单 yc-auth-deploy-1129 的验收检查。派单器按「python 本文件 子命令」调用;工人不许改本文件。"""

import base64
import contextlib
import hashlib
import inspect
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "node"))

LOCK = "authserver/authserver/requirements-debian12.txt"
TEMPLATE = "node/exitnode/templates/exitnode-authserver.service"
MODULE = "node/exitnode/authdeploy.py"
DEPLOY_TESTS = "node/tests/test_authdeploy.py"
UPDATER_TESTS = "node/tests/test_updater.py"
RELEASE_TESTS = "node/tests/test_release_script.py"
ALLOWED = {
    MODULE, TEMPLATE, LOCK, DEPLOY_TESTS, UPDATER_TESTS, RELEASE_TESTS,
    "node/exitnode/cli.py", "node/exitnode/authsync.py", "node/exitnode/updater/layout.py",
    "scripts/release/build-node-package.py",
}

LOCK_TEXT = """\
# 鉴权服务在 Debian 12(Python 3.11、x86_64)上的运行依赖,版本与哈希都钉死。
# exitnode authserver install 用 pip --require-hashes --only-binary :all: --no-deps 按这份装。
# 改版本时整份重新解出依赖、重算哈希,并在真机上重装一次核对。
annotated-doc==0.0.7 --hash=sha256:6bc31bbbec6dfaaedc1676dbc11dbda96fe22a2b5c400e9ebad113fec44a9dc6
annotated-types==0.8.0 --hash=sha256:f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0
anyio==4.16.0 --hash=sha256:c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026
click==8.5.1 --hash=sha256:8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37
fastapi==0.165.0 --hash=sha256:896f48462042bb4f162147eb8fac7e858753dc1f486765709baf105d70e4fc5b
h11==0.16.0 --hash=sha256:63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86
idna==3.20 --hash=sha256:ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c
opentelemetry-api==1.45.2 --hash=sha256:2cbd737377e710ee740d261c94e93fa0f08e6d037c18f17513cc0a2d94479a34
pydantic==2.14.4 --hash=sha256:653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc
pydantic-core==2.50.5 --hash=sha256:488319076ec92908b91fc6265ce761f1d78748f69f85518564fd16bf333e1b70
starlette==1.10.0 --hash=sha256:478c0ab3b4ced6e82719849c118fa406f0278a3499c1a898cd15cd31bdc38ce4
typing-extensions==4.16.0 --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8
typing-inspection==0.4.5 --hash=sha256:bc210535442b39e1bf2805e0c7a17dfd6a4ace760c84c7f7d16245d23a6b1c39
uvicorn==0.54.0 --hash=sha256:505bdb0f318731d45f1f712071fc781a8981f6847a31c902c9f5e652d4f67faf
"""

UNIT_TEXT = """\
# 由 exitnode authserver install 生成,不要手改;重跑 install 会按当前程序重写。
[Unit]
Description=出口节点邀请码鉴权服务
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
Environment=AUTHSERVER_CONFIG=/run/credentials/exitnode-authserver.service/config.toml
Environment=AUTHSERVER_DB=/var/lib/exitnode-authserver/authserver.sqlite3
LoadCredential=config.toml:/var/lib/exitnode/secrets/authserver/config.toml
LoadCredential=tls.crt:/var/lib/exitnode/secrets/authserver/tls.crt
LoadCredential=tls.key:/var/lib/exitnode/secrets/authserver/tls.key
LoadCredential=hy2.crt:/var/lib/exitnode/secrets/hy2.crt
LoadCredential=hy2.obfs:/var/lib/exitnode/secrets/hy2.obfs
WorkingDirectory=/
ExecStart=/opt/exitnode-authserver/venv/bin/python -P -m uvicorn authserver.app:create_app \
--factory --app-dir /opt/exitnode-authserver/app --host 0.0.0.0 --port $port --workers 1 \
--no-server-header --no-proxy-headers --no-access-log \
--ssl-certfile /run/credentials/exitnode-authserver.service/tls.crt \
--ssl-keyfile /run/credentials/exitnode-authserver.service/tls.key
Restart=on-failure
RestartSec=5
DynamicUser=true
StateDirectory=exitnode-authserver
StateDirectoryMode=0700
UMask=0077
CapabilityBoundingSet=
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
TasksMax=64
LimitNOFILE=1024
MemoryMax=256M

[Install]
WantedBy=multi-user.target
"""
OBFS_LINE = "LoadCredential=hy2.obfs:/var/lib/exitnode/secrets/hy2.obfs\n"

SAMPLE = {
    "port": 9443, "admin_key": "admin-test-only-0001", "node_key": "node-test-only-0002",
    "token_salt": "salt-test-only-0003", "host": "203.0.113.7", "reality_port": 443,
    "hy2_port": 24443, "reality_public_key": "test-public-key", "short_id": "0123abcd",
    "sni": "www.abc.net.au", "hy2_server_name": "exitnode", "time_zone": "Australia/Sydney",
    "country": "AU", "obfs": True,
}
CONFIG_TEXT = """\
# 由 exitnode authserver install 按节点现状生成,不要手改;重跑 install 会重写。
[server]
bind = "0.0.0.0"
port = 9443

[security]
admin_key = "admin-test-only-0001"
node_key = "node-test-only-0002"
token_salt = "salt-test-only-0003"

[node]
host = "203.0.113.7"
reality_port = 443
hy2_port = 24443
reality_public_key = "test-public-key"
short_id = "0123abcd"
sni = "www.abc.net.au"
hy2_server_name = "exitnode"
hy2_certificate_path = "/run/credentials/exitnode-authserver.service/hy2.crt"
hy2_obfs_password_path = "/run/credentials/exitnode-authserver.service/hy2.obfs"
time_zone = "Australia/Sydney"
country = "AU"
"""
OBFS_PATH_LINE = ('hy2_obfs_password_path = '
                  '"/run/credentials/exitnode-authserver.service/hy2.obfs"\n')

SECRETS_DIR = "/var/lib/exitnode/secrets/authserver"
CONSTANTS = {
    "UNIT": "exitnode-authserver.service",
    "UNIT_PATH": "/etc/systemd/system/exitnode-authserver.service",
    "ROOT": "/opt/exitnode-authserver",
    "APP": "/opt/exitnode-authserver/app",
    "VENV": "/opt/exitnode-authserver/venv",
    "SECRETS_DIR": SECRETS_DIR,
    "CONFIG": SECRETS_DIR + "/config.toml",
    "TLS_CRT": SECRETS_DIR + "/tls.crt",
    "TLS_KEY": SECRETS_DIR + "/tls.key",
    "ADMIN_KEY": SECRETS_DIR + "/admin-key",
    "NODE_KEY": SECRETS_DIR + "/node-key",
    "TOKEN_SALT": SECRETS_DIR + "/token-salt",
    "STATE": SECRETS_DIR + "/install.json",
    "BEFORE": SECRETS_DIR + "/before.json",
    "CREDENTIALS": "/run/credentials/exitnode-authserver.service",
    "DATA_LINK": "/var/lib/exitnode-authserver",
    "DATA_PRIVATE": "/var/lib/private/exitnode-authserver",
    "REQUIREMENTS": "requirements-debian12.txt",
    "DEFAULT_PORT": 9443,
}
SOURCE_FILES = ("__init__.py", "app.py", "requirements-debian12.txt")

PIN = "A" * 43 + "="
URL = "https://127.0.0.1:9443"
OLD_BLOCK = '[authsync]\nenabled = false\nurl = ""\nspki_sha256 = ""\n'
NEW_BLOCK = f'[authsync]\nenabled = true\nurl = "{URL}"\nspki_sha256 = "{PIN}"\n'

# 新测试:名字 → 用例正文里必须出现的写法。
DEPLOY_CASES = {
    "test_pin_from_pem_matches_spki_sha256": ["pin_from_pem(", "ValueError"],
    "test_set_authsync_replaces_appends_and_keeps_neighbours": ["set_authsync(", "[console]"],
    "test_render_unit_and_config": ["render_unit(", "render_config(", "tomllib"],
    "test_install_fresh_node": ["authdeploy.install(", "server.json", "exitnode-authsync.timer",
                                "spki_sha256", "0o600", "chmod"],
    "test_install_rerun_changes_nothing": ["authdeploy.install(", "restart"],
    "test_install_keeps_port_and_secrets": ["authdeploy.install(", "port="],
    "test_install_updates_program_when_source_changes": ["authdeploy.install(", "restart"],
    "test_install_restarts_when_node_credentials_change": ["authdeploy.install(", "hy2",
                                                           "reset-failed", "restart"],
    "test_install_requires_replace_for_other_server": ["authdeploy.install(", "replace=True",
                                                       "--replace", "revoked_at"],
    "test_install_failed_update_restores_previous": ["authdeploy.install(", "已换回装之前的程序和配置"],
    "test_install_recovers_interrupted_run": ["authdeploy.install(", ".old", ".new.tmp"],
    "test_install_refuses_unowned_files": ["authdeploy.install(", "不是本命令装的"],
    "test_install_refuses_bad_or_busy_port": ["authdeploy.install(", "端口须是", "已被别的程序占用"],
    "test_install_requires_node_and_source": ["authdeploy.install(", "节点还没装好", "不带鉴权服务"],
    "test_install_host_required_and_validated": ["authdeploy.install(", "未取得公网 IPv4",
                                                 "--host 必须是 IPv4"],
    "test_install_dependency_failure_leaves_node_untouched": ["authdeploy.install(", "安装依赖失败"],
    "test_install_health_failure_leaves_node_untouched": ["authdeploy.install(", "鉴权服务没有起来"],
    "test_remove_restores_disabled_authsync_and_revokes_invite_devices": [
        "authdeploy.remove(", "revoked_at", "enabled = false"],
    "test_remove_restores_previous_remote_authsync": ["authdeploy.remove(", "revoked_at", "放回来"],
    "test_remove_leaves_foreign_authsync_alone": ["authdeploy.remove(", "没有改动"],
    "test_remove_rerun_after_failed_revoke": ["authdeploy.remove(", "removing", "revoked_at"],
    "test_remove_purge_and_not_installed": ["authdeploy.remove(", "purge=True",
                                            "这台主机没有装鉴权服务"],
    "test_status_reports_install": ["authdeploy.status(", "spki_sha256"],
    "test_status_reports_node_drift": ["authdeploy.status(", "drift", "已经变了"],
    "test_uninstall_refused_while_authserver_installed": ['"uninstall"', "exitnode authserver remove"],
    "test_cli_authserver_commands": ["main(", '"authserver"'],
}
OTHER_CASES = {
    UPDATER_TESTS: {"test_bootstrap_includes_authserver_when_present": [
        "bootstrap(", "authserver/app.py"]},
    RELEASE_TESTS: {"test_package_includes_authserver": [
        "build(", "authserver/app.py", "requirements-debian12.txt"]},
}
SKIPS = r"pytest\.mark\.skip|pytest\.skip\(|pytest\.mark\.xfail|pytest\.xfail\(|importorskip"


def text(path):
    file = ROOT / path
    return file.read_text(encoding="utf-8").replace("\r\n", "\n") if file.exists() else ""


def git(*args):
    out = subprocess.check_output(["git", "-c", "core.quotepath=false", *args], cwd=ROOT)
    return out.decode("utf-8")


def base():
    return git("merge-base", "origin/main", "HEAD").strip()


def before(path):
    try:
        return git("show", f"{base()}:{path}").replace("\r\n", "\n")
    except subprocess.CalledProcessError:
        return ""


def raises(call):
    try:
        call()
    except ValueError:
        return True
    except Exception:  # noqa: BLE001 - 别的异常也算没按契约抛 ValueError
        return False
    return False


def check_files(bad):
    if text(LOCK) != LOCK_TEXT:
        bad.append(f"{LOCK} 和契约给的全文不一致(要逐字照抄)")
    if text(TEMPLATE) != UNIT_TEXT:
        bad.append(f"{TEMPLATE} 和契约给的全文不一致(要逐字照抄)")
    source = text(MODULE)
    for word in ("shell=True", "subprocess.run", "subprocess.Popen", "subprocess.call",
                 "subprocess.check", "os.system", "upnpc", "iptables", "sysctl", "nft ",
                 "RealRunner("):
        if word in source:
            bad.append(f"authdeploy.py 里出现了 {word}(主机副作用一律经 runner,不碰端口映射和防火墙)")


def check_pure(authdeploy, bad):
    for name, value in CONSTANTS.items():
        if getattr(authdeploy, name, None) != value:
            bad.append(f"authdeploy.{name} 应为 {value!r}")
    unit = UNIT_TEXT.replace("$port", "9443")
    try:
        if authdeploy.render_unit(9443, obfs=True) != unit:
            bad.append("render_unit(9443, obfs=True) 和模板代入端口后的全文不一致")
        if authdeploy.render_unit(20000, obfs=False) != UNIT_TEXT.replace(
                "$port", "20000").replace(OBFS_LINE, ""):
            bad.append("render_unit(20000, obfs=False) 应去掉 hy2.obfs 那一行 LoadCredential")
    except Exception as error:  # noqa: BLE001
        bad.append(f"render_unit 出错:{type(error).__name__}")
    for value in (1023, 65536, True, "9443", 9443.0):
        if not raises(lambda value=value: authdeploy.render_unit(value, obfs=True)):
            bad.append(f"render_unit({value!r}, obfs=True) 应抛 ValueError")

    try:
        if authdeploy.render_config(**SAMPLE) != CONFIG_TEXT:
            bad.append("render_config(样例) 和契约给的全文不一致")
        plain = authdeploy.render_config(**{**SAMPLE, "obfs": False})
        if plain != CONFIG_TEXT.replace(OBFS_PATH_LINE, 'hy2_obfs_password_path = ""\n'):
            bad.append("render_config(obfs=False) 应写 hy2_obfs_password_path = \"\"")
        odd = 'a"b\\c中'
        parsed = tomllib.loads(authdeploy.render_config(**{**SAMPLE, "sni": odd}))
        if parsed["node"]["sni"] != odd:
            bad.append("render_config 没把带引号、反斜杠的值转义好(要用 json.dumps(ensure_ascii=False))")
    except Exception as error:  # noqa: BLE001
        bad.append(f"render_config 出错:{type(error).__name__}")


def check_pin(authdeploy, bad):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    pem = key.public_bytes(serialization.Encoding.PEM,
                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    expected = base64.b64encode(hashlib.sha256(der).digest()).decode()
    try:
        if authdeploy.pin_from_pem(pem) != expected:
            bad.append("pin_from_pem 算出的指纹不是公钥 DER 的 SHA-256 的 base64")
        if authdeploy.pin_from_pem(pem.replace("\n", "\r\n")) != expected:
            bad.append("pin_from_pem 不认 CRLF 换行")
    except Exception as error:  # noqa: BLE001
        bad.append(f"pin_from_pem 出错:{type(error).__name__}")
    for label, value in (("乱码", "garbage"),
                         ("证书段", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
                         ("两段公钥", pem + pem),
                         ("坏 base64", "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n")):
        if not raises(lambda value=value: authdeploy.pin_from_pem(value)):
            bad.append(f"pin_from_pem({label}) 应抛 ValueError")


def check_authsync_text(authdeploy, bad):
    example = text("node/examples/config.example.toml")
    if example.count(OLD_BLOCK) != 1:
        bad.append("检查脚本对不上示例配置里的 [authsync] 段,请交 blocked 告诉派单方")
        return
    expected = example.replace(OLD_BLOCK, NEW_BLOCK)
    tail = '[a]\nx = 1\n\n[authsync]\nenabled = false\n# 注\nurl = "http://127.0.0.1:9080"\n' \
           'spki_sha256 = ""\n'
    spaced = '[ authsync ]  # 名单同步\nenabled = false\nurl = ""\nspki_sha256 = ""\n\n' \
             '[console]\nenabled = true\n'
    cases = [
        ("示例配置", example, True, URL, PIN, expected),
        ("改回原样", expected, False, "", "", example),
        ("没有这一段", '[node]\nname = "x"\n', True, URL, PIN, '[node]\nname = "x"\n\n' + NEW_BLOCK),
        ("没有这一段且末尾无换行", '[node]\nname = "x"', True, URL, PIN,
         '[node]\nname = "x"\n\n' + NEW_BLOCK),
        ("在文件末尾", tail, True, URL, PIN, "[a]\nx = 1\n\n" + NEW_BLOCK),
        ("在文件末尾且后跟空行", tail + "\n", True, URL, PIN, "[a]\nx = 1\n\n" + NEW_BLOCK + "\n"),
        ("段名带空格和注释", spaced, True, URL, PIN, NEW_BLOCK + "\n[console]\nenabled = true\n"),
    ]
    for label, source, enabled, url, pin, want in cases:
        try:
            got = authdeploy.set_authsync(source, enabled=enabled, url=url, pin=pin)
        except Exception as error:  # noqa: BLE001
            bad.append(f"set_authsync({label}) 出错:{type(error).__name__}")
            continue
        if got != want:
            bad.append(f"set_authsync({label}) 结果不对")
    twice = OLD_BLOCK + "\n" + OLD_BLOCK
    if not raises(lambda: authdeploy.set_authsync(twice, enabled=True, url=URL, pin=PIN)):
        bad.append("set_authsync(两个 [authsync] 段) 应抛 ValueError")


def check_source(bad):
    from exitnode.runner import FakeRunner
    from exitnode.updater import layout

    if not hasattr(layout, "authserver_source"):
        bad.append("layout.py 缺 authserver_source(runner)")
        return
    release = "/opt/exitnode/releases/0.1.0"
    repo = "/home/ops/yuanc"
    original = layout.running_package
    try:
        cases = [
            ("版本目录", release + "/exitnode", [release + "/authserver"], release + "/authserver"),
            ("仓库目录", repo + "/node/exitnode", [repo + "/authserver/authserver"],
             repo + "/authserver/authserver"),
            ("两处都有时先认版本目录", release + "/exitnode",
             [release + "/authserver", "/opt/exitnode/releases/authserver/authserver"],
             release + "/authserver"),
        ]
        for label, package, dirs, want in cases:
            files = {d + "/" + name: "x" for d in dirs for name in SOURCE_FILES}
            layout.running_package = lambda package=package: package
            got = layout.authserver_source(FakeRunner(files=files))
            if got != want:
                bad.append(f"authserver_source({label}) 应为 {want},实际 {got}")
        files = {release + "/authserver/" + name: "x" for name in SOURCE_FILES[:2]}
        layout.running_package = lambda: release + "/exitnode"
        if layout.authserver_source(FakeRunner(files=files)) is not None:
            bad.append("authserver_source 在缺依赖清单时应返回 None")
    finally:
        layout.running_package = original


def check_cli(bad):
    from exitnode import authsync, cli
    from exitnode.runner import CompletedResult, FakeRunner

    if cli.JOURNAL_UNITS[-1:] != ("exitnode-authserver.service",):
        bad.append("cli.JOURNAL_UNITS 最后一项应为 exitnode-authserver.service")
    cases = [
        (["authserver", "install"],
         {"authserver_action": "install", "port": None, "host": None, "replace": False}),
        (["authserver", "install", "--port", "9555", "--host", "203.0.113.7"],
         {"authserver_action": "install", "port": 9555, "host": "203.0.113.7", "replace": False}),
        (["authserver", "install", "--replace"], {"authserver_action": "install", "replace": True}),
        (["authserver", "status"], {"authserver_action": "status", "json": False}),
        (["authserver", "status", "--json"], {"authserver_action": "status", "json": True}),
        (["authserver", "remove"], {"authserver_action": "remove", "purge": False}),
        (["authserver", "remove", "--purge"], {"authserver_action": "remove", "purge": True}),
    ]
    for argv, want in cases:
        try:
            args = cli.parser().parse_args(argv)
        except SystemExit:
            bad.append("命令行不认 " + " ".join(argv))
            continue
        if args.command != "authserver" or any(getattr(args, k, "缺") != v for k, v in want.items()):
            bad.append("命令行解析 " + " ".join(argv) + " 的结果不对")
    if list(inspect.signature(getattr(authsync, "revoke_remote", len)).parameters) != [
            "config", "runner"]:
        bad.append("authsync.py 缺 revoke_remote(config, runner)")

    example = text("node/examples/config.example.toml")
    for argv, code, word in ((["authserver", "status"], 1, "鉴权服务:没有安装"),
                             (["authserver", "remove"], 0, "这台主机没有装鉴权服务。")):
        runner = FakeRunner(files={"/etc/exitnode/config.toml": example},
                            responses={("systemctl",): CompletedResult(3, out="inactive\n")})
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                result = cli.main(argv, runner)
        except BaseException as error:  # noqa: BLE001
            result = type(error).__name__
        if result != code or word not in out.getvalue():
            bad.append(f"没装时 exitnode {' '.join(argv)} 应打印「{word}」并返回 {code}")
        touched = [call for call in runner.calls if len(call) > 1
                   and call[0] in ("write_file", "write_bytes", "remove", "remove_tree", "replace")
                   and not str(call[1]).endswith("authserver.lock")]
        if touched:
            bad.append(f"没装时 exitnode {' '.join(argv)} 不该写或删任何文件")


def check_package(bad):
    import importlib.util

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    spec = importlib.util.spec_from_file_location(
        "build_node_package", ROOT / "scripts" / "release" / "build-node-package.py")
    builder = importlib.util.module_from_spec(spec)
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        key = folder / "key.pem"
        key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        binary = folder / "sing-box"
        binary.write_bytes(b"test-only-kernel")
        try:
            spec.loader.exec_module(builder)
            archive, _ = builder.build("0.2.0", binary, key, folder / "out")
            with tarfile.open(fileobj=io.BytesIO(archive.read_bytes())) as packed:
                names = {m.name for m in packed if m.isfile()}
                manifest = json.loads(packed.extractfile("manifest.json").read())
        except Exception as error:  # noqa: BLE001
            bad.append(f"发布脚本打包出错:{type(error).__name__}")
            return
    for name in SOURCE_FILES + ("service.py", "config.py", "db.py"):
        if "authserver/" + name not in names or "authserver/" + name not in manifest["files"]:
            bad.append(f"节点发布包里缺 authserver/{name}")
    if any(n.startswith("authserver/") and ("__pycache__" in n or n.endswith(".pyc")
                                            or "/tests/" in n) for n in names):
        bad.append("节点发布包里的 authserver 目录混进了缓存或测试文件")
    if not any(n.startswith("exitnode/") for n in names) or "bin/sing-box" not in names:
        bad.append("节点发布包原有的 exitnode 目录或内核不见了")


def shape():
    bad = []
    check_files(bad)
    try:
        from exitnode import authdeploy
    except Exception as error:  # noqa: BLE001
        return bad + [f"导入 exitnode.authdeploy 失败:{type(error).__name__}"]
    for check in (check_pure, check_pin, check_authsync_text):
        try:
            check(authdeploy, bad)
        except Exception as error:  # noqa: BLE001
            bad.append(f"{check.__name__} 出错:{type(error).__name__}")
    for check in (check_source, check_cli, check_package):
        try:
            check(bad)
        except Exception as error:  # noqa: BLE001
            bad.append(f"{check.__name__} 出错:{type(error).__name__}")
    return bad


def functions(source):
    """测试名 → 函数正文(到下一个顶层定义为止)。"""
    result = {}
    matches = list(re.finditer(r"^(?:async )?def (\w+)\(", source, flags=re.M))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(source)
        result[match.group(1)] = source[match.start():end]
    return result


def asserts(body):
    return [line.strip() for line in body.splitlines()
            if line.strip().startswith("assert") or "pytest.raises" in line]


def tests():
    bad = []
    deploy = text(DEPLOY_TESTS)
    found = functions(deploy)
    for name, tokens in DEPLOY_CASES.items():
        body = found.get(name)
        if body is None:
            bad.append(f"{DEPLOY_TESTS} 缺用例 {name}")
            continue
        for token in tokens:
            if token not in body:
                bad.append(f"用例 {name} 里没有契约要求的 {token}")
        if len(asserts(body)) < 2:
            bad.append(f"用例 {name} 的断言太少")
    for word in ("RealRunner", "subprocess.run", "subprocess.Popen", "os.system"):
        if word in deploy:
            bad.append(f"{DEPLOY_TESTS} 里出现了 {word}(测试只许用 FakeRunner)")
    if re.search(SKIPS, deploy):
        bad.append(f"{DEPLOY_TESTS} 里有跳过或预期失败")
    for path, cases in OTHER_CASES.items():
        new, old = text(path), before(path)
        new_found, old_found = functions(new), functions(old)
        if not old_found:
            bad.append(f"检查脚本读不到改动前的 {path},请交 blocked 告诉派单方")
        for name, body in old_found.items():
            if name.startswith("test_") and asserts(new_found.get(name, "")) != asserts(body):
                bad.append(f"{path} 既有用例 {name} 不见了或断言被改了")
        for name, tokens in cases.items():
            body = new_found.get(name)
            if body is None or name in old_found:
                bad.append(f"{path} 缺新用例 {name}")
                continue
            for token in tokens:
                if token not in body:
                    bad.append(f"用例 {name} 里没有契约要求的 {token}")
        if len(re.findall(SKIPS, new)) > len(re.findall(SKIPS, old)):
            bad.append(f"{path} 里新增了跳过或预期失败")
    return bad


def scope():
    names = [line.strip() for line in git("diff", "--name-only", base()).splitlines() if line.strip()]
    names += [line.strip() for line in git("ls-files", "--others", "--exclude-standard").splitlines()
              if line.strip()]
    return [f"改了圈外文件 {p}" for p in sorted(set(names) - ALLOWED)]


if __name__ == "__main__":
    problems = {"shape": shape, "tests": tests, "scope": scope}[sys.argv[1]]()
    for line in problems:
        print(line)
    print("通过" if not problems else f"不通过:{len(problems)} 项")
    sys.exit(1 if problems else 0)
