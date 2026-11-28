"""同机鉴权服务的安装事务；主机操作统一经过 Runner。"""

import base64
import binascii
import contextlib
import hashlib
import io
import ipaddress
import json
import re
import secrets
import tomllib
from importlib.resources import files
from string import Template

from . import authsync, device, netinfo, service
from .config import load
from .console import install as console_install
from .log import redact
from .manifest import Manifest
from .proxy.keys import ensure_reality_keys
from .runner import RunnerError
from .updater import layout

UNIT = "exitnode-authserver.service"
UNIT_PATH = "/etc/systemd/system/exitnode-authserver.service"
ROOT = "/opt/exitnode-authserver"
APP = ROOT + "/app"
VENV = ROOT + "/venv"
SECRETS_DIR = service.SECRETS + "/authserver"
CONFIG = SECRETS_DIR + "/config.toml"
TLS_CRT = SECRETS_DIR + "/tls.crt"
TLS_KEY = SECRETS_DIR + "/tls.key"
ADMIN_KEY = SECRETS_DIR + "/admin-key"
NODE_KEY = SECRETS_DIR + "/node-key"
TOKEN_SALT = SECRETS_DIR + "/token-salt"
STATE = SECRETS_DIR + "/install.json"
BEFORE = SECRETS_DIR + "/before.json"
CREDENTIALS = "/run/credentials/exitnode-authserver.service"
DATA_LINK = "/var/lib/exitnode-authserver"
DATA_PRIVATE = "/var/lib/private/exitnode-authserver"
REQUIREMENTS = "requirements-debian12.txt"
DEFAULT_PORT = 9443

BUSY = "节点正在更新或同步名单,请稍后重跑"
UNOWNED = "已有同名的鉴权服务文件,不是本命令装的;请先由维护人员确认"
CERT_ERROR = "鉴权服务证书生成失败,请检查 openssl;命令输出已隐藏"
HEALTH_ERROR = "鉴权服务没有起来,请用 journalctl -u exitnode-authserver 查看原因"
OLD_UNIT = SECRETS_DIR + "/unit.old"


def pin_from_pem(pem: str) -> str:
    match = re.fullmatch(
        r"\s*-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*"
        r"-----END PUBLIC KEY-----\s*", pem)
    if match is None:
        raise ValueError("公钥 PEM 格式不对")
    try:
        der = base64.b64decode(re.sub(r"\s", "", match[1]), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("公钥 base64 格式不对") from None
    if not der:
        raise ValueError("公钥为空")
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def render_unit(port, *, obfs) -> str:
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("端口须是 1024 到 65535 之间的整数")
    text = files("exitnode").joinpath("templates", "exitnode-authserver.service").read_text(
        encoding="utf-8")
    if not obfs:
        text = text.replace("LoadCredential=hy2.obfs:/var/lib/exitnode/secrets/hy2.obfs\n", "")
    return Template(text).substitute(port=port)


def render_config(*, port, admin_key, node_key, token_salt, host, reality_port, hy2_port,
                  reality_public_key, short_id, sni, hy2_server_name, time_zone, country,
                  obfs) -> str:
    def quoted(value):
        return json.dumps(value, ensure_ascii=False)

    lines = [
        "# 由 exitnode authserver install 按节点现状生成,不要手改;重跑 install 会重写。",
        "[server]", 'bind = "0.0.0.0"', f"port = {port}", "", "[security]",
        "admin_key = " + quoted(admin_key), "node_key = " + quoted(node_key),
        "token_salt = " + quoted(token_salt), "", "[node]", "host = " + quoted(host),
        f"reality_port = {reality_port}", f"hy2_port = {hy2_port}",
        "reality_public_key = " + quoted(reality_public_key), "short_id = " + quoted(short_id),
        "sni = " + quoted(sni), "hy2_server_name = " + quoted(hy2_server_name),
        "hy2_certificate_path = " + quoted(CREDENTIALS + "/hy2.crt"),
        "hy2_obfs_password_path = " + quoted(CREDENTIALS + "/hy2.obfs" if obfs else ""),
        "time_zone = " + quoted(time_zone), "country = " + quoted(country),
    ]
    return "\n".join(lines) + "\n"


def set_authsync(text, *, enabled, url, pin) -> str:
    lines = text.splitlines(keepends=True)
    heads = [i for i, line in enumerate(lines)
             if re.fullmatch(r"\s*\[\s*authsync\s*\]\s*(#.*)?", line.rstrip("\r\n"))]
    if len(heads) > 1:
        raise ValueError("节点配置里有多个 [authsync] 段")
    block = ("[authsync]\nenabled = " + ("true" if enabled else "false") + "\nurl = "
             + json.dumps(url, ensure_ascii=False) + "\nspki_sha256 = "
             + json.dumps(pin, ensure_ascii=False) + "\n")
    if not heads:
        return text + ("" if text.endswith("\n") else "\n") + "\n" + block
    start = heads[0]
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].lstrip().startswith("[")), len(lines))
    while end > start + 1 and (not lines[end - 1].strip()
                             or lines[end - 1].lstrip().startswith("#")):
        end -= 1
    return "".join(lines[:start]) + block + "".join(lines[end:])


def _path(config, name):
    return config.node.data_dir.rstrip("/") + "/" + name


def _read_json(runner, path):
    if not runner.exists(path):
        return {}
    value = json.loads(runner.read_file(path))
    if not isinstance(value, dict):
        raise ValueError("鉴权服务安装记录格式不对")
    return value


def _write(runner, path, text, mode=0o600):
    if runner.exists(path) and runner.read_file(path) == text:
        return False
    temporary = path + ".tmp"
    try:
        runner.write_file(temporary, text, mode)
        runner.replace(temporary, path)
    finally:
        if runner.exists(temporary):
            runner.remove(temporary)
    return True


def _write_json(runner, path, value):
    return _write(runner, path, json.dumps(value, ensure_ascii=False) + "\n")


def _busy(config, runner):
    if any(runner.lock_busy(_path(config, name)) for name in ("updater.lock", "registry.lock")):
        raise ValueError(BUSY)


def _is(runner, action, word):
    try:
        return runner.run(["systemctl", action, UNIT], check=False).out.strip() == word
    except RunnerError:
        return False


def _local(config, state):
    return ("port" in state and "spki_sha256" in state and config.authsync.enabled
            and config.authsync.url == f"https://127.0.0.1:{state['port']}"
            and config.authsync.spki_sha256 == state["spki_sha256"])


def _address(value):
    address = ipaddress.IPv4Address(value)
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise ValueError("地址不可用")
    return str(address)


def _context(config, runner):
    keys = ensure_reality_keys(config.node.secrets_dir, service.ProxyRunner(runner))
    ctx = service.build_context(config, keys, runner)
    return keys, ctx


def _configuration(runner, port, host, keys, ctx):
    return render_config(
        port=port, host=host, admin_key=runner.read_file(ADMIN_KEY).strip(),
        node_key=runner.read_file(NODE_KEY).strip(), token_salt=runner.read_file(TOKEN_SALT).strip(),
        reality_port=ctx.reality_port, hy2_port=ctx.hy2_port, reality_public_key=keys.public_key,
        short_id=keys.short_id, sni=ctx.sni, hy2_server_name=ctx.hy2_server_name,
        time_zone=ctx.time_zone, country=ctx.country, obfs=bool(ctx.hy2_obfs_password))


def _credentials(runner, obfs):
    paths = [CONFIG, TLS_CRT, TLS_KEY, service.SECRETS + "/hy2.crt"]
    if obfs:
        paths.append(service.HY2_OBFS)
    digest = hashlib.sha256()
    for path in paths:
        content = runner.read_bytes(path)
        digest.update(path.encode("utf-8") + b"\0" + str(len(content)).encode("ascii") + b"\0")
        digest.update(content)
    return digest.hexdigest()


def _preflight(config, runner, port, host, replace):
    _busy(config, runner)
    if not all(runner.exists(path) for path in (
        service.LIVE, service.SECRETS + "/hy2.crt",
        config.node.secrets_dir.rstrip("/") + "/reality.json",
    )):
        raise ValueError("节点还没装好(缺隧道配置或备用通道凭据),请先完成 exitnode init")
    source = layout.authserver_source(runner)
    if source is None:
        raise ValueError("当前节点程序不带鉴权服务;请用带鉴权服务的发布包,或把仓库的 authserver "
                         "目录和 node 目录一起拷到小主机后,用那份 node 运行本命令")
    previous = {}
    if runner.exists(CONFIG):
        with contextlib.suppress(ValueError, OSError):
            previous = tomllib.loads(runner.read_file(CONFIG))
    if port is None:
        port = previous.get("server", {}).get("port", DEFAULT_PORT)
    used = [config.proxy.reality_port, config.proxy.hy2_port, config.admin.port]
    if config.console.enabled:
        used.append(config.console.port)
    if type(port) is not int or not 1024 <= port <= 65535 or port in used:
        raise ValueError("端口须是 1024 到 65535 之间的整数,且不能和节点已用的端口相同")
    if host is not None:
        try:
            host = _address(host)
        except (ValueError, TypeError):
            raise ValueError("--host 必须是 IPv4 数字地址") from None
    else:
        host = netinfo.public_ipv4(runner)
        if host is None:
            with contextlib.suppress(ValueError, TypeError):
                host = _address(previous.get("node", {}).get("host", ""))
        if host is None:
            raise ValueError("未取得公网 IPv4,请用 --host 手填节点公网 IPv4 地址")
    if not runner.exists(STATE) and (runner.exists(UNIT_PATH) or runner.exists(ROOT)):
        raise ValueError(UNOWNED)
    state = _read_json(runner, STATE)
    active = _is(runner, "is-active", "active")
    if ((not active or state.get("port") != port)
            and runner.tcp_connect("127.0.0.1", port, 1)):
        raise ValueError(f"端口 {port} 已被别的程序占用,请换一个端口或先停掉占用它的程序")
    keys, ctx = _context(config, runner)
    if config.authsync.enabled and not _local(config, state) and not replace:
        count = sum(d.account_id != "local" and not d.revoked_at
                    for d in device.registry(config, runner).all())
        if count:
            raise ValueError(f"名单同步现在接着别的鉴权服务,登记表里有 {count} 台经它登记、还在用的设备;"
                             "换成本机鉴权服务后这些设备会被停用。确认要换就加 --replace 重跑")
    return source, port, host, state, keys, ctx, active


def _claim(config, runner):
    runner.mkdir(SECRETS_DIR, 0o700)
    if not runner.exists(STATE):
        _write_json(runner, STATE, {"version": 1})
    if not runner.exists(BEFORE):
        _write_json(runner, BEFORE, {
            "authsync": {"enabled": config.authsync.enabled, "url": config.authsync.url,
                         "spki_sha256": config.authsync.spki_sha256},
            "node_key": runner.read_file(authsync.KEY_PATH)
            if runner.exists(authsync.KEY_PATH) else None,
            "admin_key": runner.read_file(console_install.ADMIN_KEY)
            if runner.exists(console_install.ADMIN_KEY) else None,
        })
    for path in (ADMIN_KEY, NODE_KEY, TOKEN_SALT):
        if not runner.exists(path):
            _write(runner, path, secrets.token_urlsafe(32) + "\n")


def _certificate(runner):
    key_tmp, crt_tmp = TLS_KEY + ".new.tmp", TLS_CRT + ".new.tmp"

    def nonempty(path):
        return runner.exists(path) and bool(runner.read_file(path).strip())

    have_key, have_crt = runner.exists(TLS_KEY), runner.exists(TLS_CRT)
    if have_key and not have_crt and nonempty(crt_tmp):
        runner.replace(crt_tmp, TLS_CRT)
    elif not have_key and not have_crt:
        try:
            if not (nonempty(key_tmp) and nonempty(crt_tmp)):
                for path in (key_tmp, crt_tmp):
                    runner.write_file(path, "", 0o600)
                runner.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key_tmp,
                            "-out", crt_tmp, "-days", "3650", "-subj", "/CN=exitnode-authserver"])
            if not (nonempty(key_tmp) and nonempty(crt_tmp)):
                raise ValueError(CERT_ERROR)
            runner.replace(key_tmp, TLS_KEY)
            runner.replace(crt_tmp, TLS_CRT)
        except (OSError, RunnerError, ValueError):
            for path in (key_tmp, crt_tmp):
                if runner.exists(path):
                    runner.remove(path)
            raise ValueError(CERT_ERROR) from None
    elif have_key != have_crt:
        raise ValueError("鉴权服务证书与私钥不成对,已有文件未覆盖")
    try:
        return pin_from_pem(runner.run([
            "openssl", "x509", "-in", TLS_CRT, "-pubkey", "-noout"]).out)
    except (OSError, RunnerError, ValueError):
        raise ValueError(CERT_ERROR) from None


def _discard(runner, path):
    if runner.is_dir(path):
        runner.remove_tree(path)
    elif runner.exists(path) or runner.readlink(path) is not None:
        runner.remove(path)


def _old_pairs():
    return ((APP, APP + ".old"), (VENV, VENV + ".old"),
            (CONFIG, CONFIG + ".old"), (UNIT_PATH, OLD_UNIT))


def _recover_old(runner):
    for current, old in _old_pairs():
        if not runner.exists(old):
            continue
        if runner.exists(current):
            _discard(runner, old)
        elif current == UNIT_PATH:
            _write(runner, current, runner.read_file(old), 0o644)
            runner.run(["systemctl", "daemon-reload"])
            runner.remove(old)
        else:
            runner.replace(old, current)
    for path in (APP + ".new", VENV + ".new"):
        runner.remove_tree(path)


def _rollback(runner, restarted):
    restored = False
    for path in (APP + ".new", VENV + ".new"):
        runner.remove_tree(path)
    for current, old in _old_pairs():
        if not runner.exists(old):
            continue
        if current == UNIT_PATH:
            _write(runner, current, runner.read_file(old), 0o644)
            runner.run(["systemctl", "daemon-reload"])
            runner.remove(old)
        else:
            _discard(runner, current)
            runner.replace(old, current)
        restored = True
    if restarted:
        for action in ("reset-failed", "restart"):
            with contextlib.suppress(RunnerError):
                runner.run(["systemctl", action, UNIT], check=False)
    return restored


def _program(runner, source, state):
    expected = layout.hashes(runner, source)
    requirements = hashlib.sha256(runner.read_bytes(source + "/" + REQUIREMENTS)).hexdigest()
    need_app = (not runner.exists(APP + "/authserver")
                or layout.hashes(runner, APP + "/authserver") != expected)
    need_venv = (not runner.exists(VENV + "/bin/python")
                 or state.get("requirements_sha256") != requirements)
    runner.mkdir(ROOT, 0o755)
    app = APP + ".new" if need_app else APP
    venv = VENV + ".new" if need_venv else VENV
    if need_app:
        runner.mkdir(app, 0o755)
        runner.copy_tree(source, app + "/authserver")
        if layout.hashes(runner, app + "/authserver") != expected:
            raise ValueError("鉴权服务程序复制后校验不一致")
    if need_venv:
        try:
            runner.run(["/usr/bin/python3", "-m", "venv", venv], timeout=300)
        except (OSError, RunnerError):
            raise ValueError("建虚拟环境失败,请确认已执行 apt install python3-venv") from None
        try:
            runner.run([venv + "/bin/python", "-m", "pip", "install", "--no-input",
                        "--disable-pip-version-check", "--no-cache-dir", "--require-hashes",
                        "--only-binary", ":all:", "--no-deps", "-r",
                        app + "/authserver/" + REQUIREMENTS], timeout=900)
        except (OSError, RunnerError):
            raise ValueError("安装依赖失败(要能访问 PyPI);命令输出已隐藏") from None
    for changed, path in ((need_app, app), (need_venv, venv)):
        if changed:
            runner.run(["chmod", "-R", "u=rwX,go=rX", path])
    try:
        runner.run([venv + "/bin/python", "-P", "-c",
                    f"import sys; sys.path.insert(0, '{app}'); import authserver.app"])
    except (OSError, RunnerError):
        raise ValueError("鉴权服务程序在新环境里导入失败;命令输出已隐藏") from None
    for changed, current in ((need_app, APP), (need_venv, VENV)):
        if changed:
            if runner.exists(current):
                runner.replace(current, current + ".old")
            runner.replace(current + ".new", current)
    return requirements, need_app or need_venv


def _healthy(runner, port, pin, key):
    for _ in range(30):
        try:
            result = runner.run([
                "curl", "--silent", "--show-error", "--fail", "--connect-timeout", "3",
                "--max-time", "10", "--proto", "=https", "--insecure", "--pinnedpubkey",
                "sha256//" + pin, "-H", "@-", f"https://127.0.0.1:{port}/node/allowed"],
                check=False, input="X-Node-Key: " + key + "\n", timeout=15)
            payload = json.loads(result.out)
            if (result.code == 0 and isinstance(payload, dict)
                    and isinstance(payload.get("version"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", payload["version"])
                    and isinstance(payload.get("allowed"), list)):
                return
        except (RunnerError, OSError, ValueError):
            pass
        runner.sleep(1)
    raise ValueError(HEALTH_ERROR)


def _deploy(runner, source, state, port, host, keys, ctx, active, pin):
    restarted = False
    try:
        _recover_old(runner)
        text = _configuration(runner, port, host, keys, ctx)
        if not runner.exists(CONFIG) or runner.read_file(CONFIG) != text:
            if runner.exists(CONFIG):
                runner.replace(CONFIG, CONFIG + ".old")
            _write(runner, CONFIG, text)
        requirements, program_changed = _program(runner, source, state)
        obfs = bool(ctx.hy2_obfs_password)
        unit = render_unit(port, obfs=obfs)
        unit_changed = not runner.exists(UNIT_PATH) or runner.read_file(UNIT_PATH) != unit
        if unit_changed:
            if runner.exists(UNIT_PATH):
                _write(runner, OLD_UNIT, runner.read_file(UNIT_PATH))
            _write(runner, UNIT_PATH, unit, 0o644)
            runner.run(["systemctl", "daemon-reload"])
        runner.run(["systemctl", "enable", UNIT])
        credentials = _credentials(runner, obfs)
        if (not active or program_changed or unit_changed
                or credentials != state.get("credentials_sha256")):
            with contextlib.suppress(RunnerError):
                runner.run(["systemctl", "reset-failed", UNIT], check=False)
            restarted = True
            try:
                runner.run(["systemctl", "restart", UNIT])
            except (OSError, RunnerError):
                raise ValueError(HEALTH_ERROR) from None
        _healthy(runner, port, pin, runner.read_file(NODE_KEY).strip())
        for _, old in _old_pairs():
            _discard(runner, old)
        return requirements, credentials
    except (OSError, RunnerError, ValueError) as exc:
        if _rollback(runner, restarted):
            raise ValueError(str(exc) + ";已换回装之前的程序和配置") from None
        raise


def _stage_node(runner, config_path, *, enabled, url, pin):
    temporary = config_path + ".authserver.tmp"
    try:
        original = runner.read_file(config_path)
        text = set_authsync(original, enabled=enabled, url=url, pin=pin)
        if text == original:
            return None
        runner.write_file(temporary, text, 0o644)
        load(temporary, runner)
    except (ValueError, OSError, RunnerError):
        if runner.exists(temporary):
            runner.remove(temporary)
        raise ValueError(f"节点配置里的 [authsync] 段改不了,请手工检查 {config_path}") from None
    return temporary


def _console(config, runner, changed):
    if (config.console.enabled and runner.exists(console_install.DROPIN)
            and console_install.sync_dropin(config, runner)):
        changed = True
        runner.run(["systemctl", "daemon-reload"])
    if changed:
        with contextlib.suppress(RunnerError):
            runner.run(["systemctl", "try-restart", "exitnode-console.service"], check=False)


def _attach(config, config_path, runner, port, pin):
    temporary = _stage_node(runner, config_path, enabled=True,
                            url=f"https://127.0.0.1:{port}", pin=pin)
    changed = False
    try:
        for path, source in ((authsync.KEY_PATH, NODE_KEY), (console_install.ADMIN_KEY, ADMIN_KEY)):
            changed = _write(runner, path, runner.read_file(source).strip() + "\n") or changed
        if temporary:
            runner.replace(temporary, config_path)
            changed = True
    finally:
        if temporary and runner.exists(temporary):
            runner.remove(temporary)
    current = load(config_path, runner)
    manifest = Manifest(_path(config, "manifest.json"), runner)

    def enable():
        runner.run(["systemctl", "enable", "--now", "exitnode-authsync.timer"])

    try:
        if not manifest.apply("启用名单同步定时器", enable,
                              {"kind": "systemctl", "unit": "exitnode-authsync.timer"}):
            enable()
    except (OSError, RunnerError, ValueError):
        raise ValueError("名单同步定时器启用失败,请用 journalctl -u exitnode-authsync 查看原因") from None
    _console(current, runner, changed)
    for _ in range(10):
        if not runner.lock_busy(_path(current, "registry.lock")):
            break
        runner.sleep(2)
    if runner.lock_busy(_path(current, "registry.lock")):
        return False
    with contextlib.redirect_stdout(io.StringIO()):
        synced = authsync.tick(current, runner)
    if synced != 0:
        raise ValueError("名单同步第一次没有成功:" + (
            authsync.status(current, runner)["last_error"] or "原因不明"))
    return True


def install(config, config_path, runner, *, port=None, host=None, replace=False) -> int:
    lock = _path(config, "authserver.lock")
    acquired = False
    try:
        acquired = runner.acquire_lock(lock)
        if not acquired:
            raise ValueError("另一个鉴权服务安装或撤回正在进行")
        source, port, host, state, keys, ctx, active = _preflight(
            config, runner, port, host, replace)
        _claim(config, runner)
        pin = _certificate(runner)
        requirements, credentials = _deploy(
            runner, source, state, port, host, keys, ctx, active, pin)
        _write_json(runner, STATE, {"version": 1, "port": port, "host": host,
                                   "spki_sha256": pin, "requirements_sha256": requirements,
                                   "credentials_sha256": credentials})
        synced = _attach(config, config_path, runner, port, pin)
        directory = _path(config, "export")
        runner.mkdir(directory, 0o700)
        export = directory + "/server.json"
        _write(runner, export, json.dumps({"server_url": f"https://{host}:{port}",
                                         "server_spki_sha256": pin}, ensure_ascii=False) + "\n", 0o644)
        print(f"鉴权服务已装好并在运行:https://{host}:{port}")
        print("证书公钥指纹:" + pin)
        print("分发版客户端用的 server.json 已写到 " + export)
        if synced:
            print("名单同步已接到本机鉴权服务,刚同步过一次。")
        else:
            print("名单同步已接到本机鉴权服务,第一次同步交给定时器,一分钟内用 exitnode authserver status 查看。")
        print(f"从外网用邀请码登录,要在家里路由器上把 TCP {port} 转发到这台主机;本命令不替你开端口。")
        return 0
    except (OSError, RunnerError, ValueError) as exc:
        print("失败项:" + redact(str(exc)))
        print("下一步:排除问题后重跑 exitnode authserver install 续装,或用 exitnode authserver remove 撤回。")
        return 1
    finally:
        if acquired:
            runner.release_lock(lock)


def _detach(config, config_path, runner, state):
    if not (_local(config, state) or state.get("removing") is True):
        return None, 0
    state["removing"] = True
    _write_json(runner, STATE, state)
    before = _read_json(runner, BEFORE)
    target = before.get("authsync", {"enabled": False, "url": "", "spki_sha256": ""})
    temporary = _stage_node(runner, config_path, enabled=target["enabled"],
                            url=target["url"], pin=target["spki_sha256"])
    changed = False
    if temporary:
        runner.replace(temporary, config_path)
        changed = True
    old_key = before.get("node_key")
    if old_key is None:
        if runner.exists(authsync.KEY_PATH):
            runner.remove(authsync.KEY_PATH)
            changed = True
    else:
        changed = _write(runner, authsync.KEY_PATH, old_key) or changed
    changed = _write(runner, console_install.ADMIN_KEY, before.get("admin_key") or "") or changed
    current = load(config_path, runner)
    _console(current, runner, changed)
    return target, authsync.revoke_remote(current, runner)


def remove(config, config_path, runner, *, purge=False) -> int:
    lock = _path(config, "authserver.lock")
    acquired = False
    try:
        acquired = runner.acquire_lock(lock)
        if not acquired:
            raise ValueError("另一个鉴权服务安装或撤回正在进行")
        _busy(config, runner)
        if not runner.exists(STATE):
            if runner.exists(UNIT_PATH) or runner.exists(ROOT):
                raise ValueError(UNOWNED)
            if purge and any(runner.exists(path) or runner.readlink(path) is not None
                             for path in (SECRETS_DIR, DATA_LINK, DATA_PRIVATE)):
                for path in (SECRETS_DIR, DATA_LINK, DATA_PRIVATE):
                    runner.remove_tree(path)
                print("这台主机没有装鉴权服务;保留的数据库和密钥已删除。")
            else:
                print("这台主机没有装鉴权服务。")
            return 0
        state = _read_json(runner, STATE)
        target, count = _detach(config, config_path, runner, state)
        with contextlib.suppress(RunnerError):
            runner.run(["systemctl", "disable", "--now", UNIT], check=False)
        if runner.exists(UNIT_PATH):
            runner.remove(UNIT_PATH)
            runner.run(["systemctl", "daemon-reload"], check=False)
        runner.remove_tree(ROOT)
        for path in (_path(config, "export/server.json"), OLD_UNIT):
            if runner.exists(path):
                runner.remove(path)
        if purge:
            runner.remove_tree(DATA_PRIVATE)
            if runner.readlink(DATA_LINK) is not None:
                runner.remove(DATA_LINK)
            # 安装记录最后清理；前面的任一步失败仍能继续撤回。
            runner.remove_tree(SECRETS_DIR)
        else:
            for path in (BEFORE, STATE):
                if runner.exists(path):
                    runner.remove(path)
        if target is None:
            print("鉴权服务已撤回;名单同步现在不指向本机鉴权服务,没有改动。")
        elif not target["enabled"]:
            print(f"鉴权服务已撤回;名单同步已恢复成装之前的设置(停用),停用了 {count} 台经邀请码登记的设备。")
        else:
            print("鉴权服务已撤回;名单同步已恢复成装之前的设置,指向 " + target["url"]
                  + f";先停用了 {count} 台经邀请码登记的设备,那边的鉴权服务下一轮同步会把它名下的设备放回来。")
        if purge:
            print("数据库和密钥已删除。")
        else:
            print("数据库和密钥保留在 /var/lib/exitnode-authserver 与 /var/lib/exitnode/secrets/authserver;"
                  "要一并删掉,加 --purge。")
        return 0
    except (OSError, RunnerError, ValueError) as exc:
        print("撤回没有做完:" + redact(str(exc)) + ";排除问题后重跑 exitnode authserver remove。")
        return 1
    finally:
        if acquired:
            runner.release_lock(lock)


def status(config, runner) -> dict:
    installed = runner.exists(STATE)
    state = _read_json(runner, STATE)
    sync_status = authsync.status(config, runner)
    result = {"installed": installed, "active": _is(runner, "is-active", "active"),
              "enabled": _is(runner, "is-enabled", "enabled"),
              "url": f"https://{state['host']}:{state['port']}"
              if "host" in state and "port" in state else None,
              "spki_sha256": state.get("spki_sha256"), "program": None, "drift": None,
              "authsync": {"enabled": config.authsync.enabled, "url": config.authsync.url,
                           "last_ok_at": sync_status["last_ok_at"],
                           "last_error": sync_status["last_error"]}}
    if not installed:
        return result
    source = layout.authserver_source(runner)
    result["program"] = "no_source" if source is None else "different"
    if source is not None and runner.exists(APP + "/authserver"):
        result["program"] = ("same" if layout.hashes(runner, source) == layout.hashes(
            runner, APP + "/authserver") else "different")
    result["drift"] = True
    try:
        keys, ctx = _context(config, runner)
        result["drift"] = (
            _configuration(runner, state["port"], state["host"], keys, ctx) != runner.read_file(CONFIG)
            or render_unit(state["port"], obfs=bool(ctx.hy2_obfs_password)) != runner.read_file(UNIT_PATH)
            or _credentials(runner, bool(ctx.hy2_obfs_password)) != state.get("credentials_sha256"))
    except (OSError, RunnerError, ValueError, KeyError):
        pass
    return result


def print_status(value):
    if not value["installed"]:
        print("鉴权服务:没有安装")
        return
    print("鉴权服务:" + ("运行中" if value["active"] else "没有运行")
          + "(开机自启:" + ("是" if value["enabled"] else "否") + ")")
    print("地址:" + (value["url"] or ""))
    print("证书公钥指纹:" + (value["spki_sha256"] or ""))
    print({"same": "程序:和当前节点程序带的一致",
           "different": "程序:和当前节点程序带的不一致,重跑 install 会换成新的",
           "no_source": "程序:当前节点程序不带鉴权服务,没法比对"}[value["program"]])
    print("节点参数:已经变了,请重跑 exitnode authserver install" if value["drift"]
          else "节点参数:和鉴权服务里的一致")
    sync = value["authsync"]
    print("名单同步:最近一次成功 " + sync["last_ok_at"] if sync["last_ok_at"]
          else "名单同步:" + (sync["last_error"] or "还没有成功过"))
