"""鉴权服务部署事务只操作内存主机，不运行真实外部命令。"""

import base64
import hashlib
import json
import tomllib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from exitnode import authdeploy, authsync, device, service
from exitnode.cli import main
from exitnode.config import load
from exitnode.console import install as console_install
from exitnode.proxy.registry import Device
from exitnode.runner import CompletedResult, FakeRunner, RunnerError
from exitnode.updater import layout
from test_cli import CONFIG, EXAMPLE, fake

SOURCE = "/opt/exitnode/releases/0.1.0/authserver"
PEM = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
PIN = base64.b64encode(hashlib.sha256(serialization.load_pem_public_key(PEM.encode()).public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()


class DeployRunner(FakeRunner):
    active = False
    enabled = False
    health = True
    pip_ok = True
    public = True
    revoke_busy = False

    def run(self, argv, check=True, input=None, timeout=30):
        command = tuple(argv)
        result = None
        if command[:2] == ("openssl", "req"):
            self.write_file(argv[argv.index("-keyout") + 1], "test-private-key\n", 0o600)
            self.write_file(argv[argv.index("-out") + 1], "test-certificate\n", 0o600)
            result = CompletedResult()
        elif command[:2] == ("openssl", "x509") and "-pubkey" in argv:
            result = CompletedResult(out=PEM)
        elif command[:3] == ("/usr/bin/python3", "-m", "venv"):
            self.mkdir(argv[3], 0o755)
            self.mkdir(argv[3] + "/bin", 0o755)
            self.write_file(argv[3] + "/bin/python", "python", 0o755)
            result = CompletedResult()
        elif command[0].startswith(authdeploy.VENV) and command[1:3] == ("-m", "pip"):
            result = CompletedResult(0 if self.pip_ok else 1)
        elif ((command[0].startswith(authdeploy.VENV) and "-c" in argv)
              or command[:2] == ("chmod", "-R")):
            result = CompletedResult()
        elif command[:2] == ("systemctl", "is-active") and argv[-1] == authdeploy.UNIT:
            result = CompletedResult(0 if self.active else 3, "active" if self.active else "inactive")
        elif command[:2] == ("systemctl", "is-enabled") and argv[-1] == authdeploy.UNIT:
            result = CompletedResult(0 if self.enabled else 1, "enabled" if self.enabled else "disabled")
        elif command[:2] == ("systemctl", "restart") and argv[-1] == authdeploy.UNIT:
            self.active = True
            result = CompletedResult()
        elif command[:2] == ("systemctl", "enable") and argv[-1] == authdeploy.UNIT:
            self.enabled = True
            result = CompletedResult()
        elif command[:2] == ("systemctl", "disable") and argv[-1] == authdeploy.UNIT:
            self.active = self.enabled = False
            result = CompletedResult()
        elif argv[0] == "curl":
            if argv[-1].endswith("/node/allowed"):
                result = CompletedResult(out=json.dumps({"version": "a" * 64, "allowed": []}))
                if not self.health:
                    result = CompletedResult(7, "not ready")
            elif argv[-1].endswith("/node/heartbeat"):
                result = CompletedResult()
            else:
                result = CompletedResult(out="ip=203.0.113.9\n") if self.public else CompletedResult(7)
        if result is None:
            return super().run(argv, check=check, input=input, timeout=timeout)
        self.calls.append(("run", command, check, input))
        if check and result.code:
            raise RunnerError("模拟失败")
        return result

    def lock_busy(self, path):
        if self.revoke_busy and path.endswith("registry.lock"):
            # 首次检查放行，随后停用阶段才出现竞争。
            self.revoke_checks += 1
            if self.revoke_checks > 1:
                return True
        return super().lock_busy(path)


@pytest.fixture
def host(monkeypatch, capsys):
    original = fake(pairing=True)
    runner = DeployRunner(files=original.files, responses=original.responses,
                          connections=original.connections)
    runner.files[CONFIG] = EXAMPLE
    runner.responses[("/opt/exitnode/current/bin/sing-box", "check")] = CompletedResult()
    assert main(["init"], runner) == 0
    monkeypatch.setattr(layout, "running_package", lambda: SOURCE.rsplit("/", 1)[0] + "/exitnode")
    for name, content in (("__init__.py", ""), ("app.py", "# application\n"),
                          ("requirements-debian12.txt", "test-only==1\n")):
        runner.files[SOURCE + "/" + name] = content
    runner.calls.clear()
    capsys.readouterr()
    return load(CONFIG, runner), runner


def commands(runner):
    return [c[1] for c in runner.calls if c[0] == "run"]


def clean(runner):
    return not any(p.endswith((".old", ".new")) or ".new/" in p or ".old/" in p
                   for p in set(runner.files) | runner.directories)


def row(n, account="invite"):
    return Device(f"device-{n}", account, "windows", f"设备{n}",
                  f"00000000-0000-4000-8000-{n:012d}", f"test-password-{n}", "now")


def remote(config, runner):
    runner.files[CONFIG] = authdeploy.set_authsync(runner.files[CONFIG], enabled=True,
                                                 url="https://203.0.113.8:9443", pin=PIN)
    runner.files[authsync.KEY_PATH] = "old-node-key\n"
    return load(CONFIG, runner)


def test_pin_from_pem_matches_spki_sha256():
    assert authdeploy.pin_from_pem(PEM) == PIN
    assert authdeploy.pin_from_pem(" \n" + PEM.replace("\n", "\r\n") + " ") == PIN
    for value in ("garbage", PEM + PEM, PEM.replace("PUBLIC KEY", "CERTIFICATE"),
                  "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----"):
        with pytest.raises(ValueError):
            authdeploy.pin_from_pem(value)


def test_set_authsync_replaces_appends_and_keeps_neighbours():
    original = '[authsync]\nenabled = false\nurl = ""\nspki_sha256 = ""\n'
    text = "# before\n" + original + '\n# next\n[console]\nenabled = true\n'
    new = authdeploy.set_authsync(text, enabled=True, url="https://127.0.0.1:9443", pin=PIN)
    assert new.startswith("# before\n[authsync]\nenabled = true\n")
    assert new.endswith('\n# next\n[console]\nenabled = true\n')
    assert authdeploy.set_authsync(new, enabled=False, url="", pin="") == text
    assert authdeploy.set_authsync('[node]\nname = "x"', enabled=False, url="", pin="") == (
        '[node]\nname = "x"\n\n' + original)
    with pytest.raises(ValueError):
        authdeploy.set_authsync(original * 2, enabled=True, url="x", pin="y")


def test_render_unit_and_config():
    assert "--port 9443" in authdeploy.render_unit(9443, obfs=True)
    assert "LoadCredential=hy2.obfs:" not in authdeploy.render_unit(9555, obfs=False)
    for value in (1023, 65536, True, "9443", 9443.0):
        with pytest.raises(ValueError):
            authdeploy.render_unit(value, obfs=True)
    args = dict(port=9443, admin_key="a", node_key="b", token_salt="c", host="203.0.113.7",
                reality_port=443, hy2_port=24443, reality_public_key="key", short_id="abcd",
                sni='a"b\\c中', hy2_server_name="exitnode", time_zone="Australia/Sydney",
                country="AU", obfs=True)
    parsed = tomllib.loads(authdeploy.render_config(**args))
    assert parsed["node"]["sni"] == args["sni"]
    assert tomllib.loads(authdeploy.render_config(**{**args, "obfs": False}))["node"][
        "hy2_obfs_password_path"] == ""


def test_install_fresh_node(host, capsys):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    output = capsys.readouterr().out
    assert len(output.splitlines()) == 5
    assert all(word in output for word in ("鉴权服务已装好并在运行:", "证书公钥指纹:",
               "分发版客户端用的 server.json", "刚同步过一次", "本命令不替你开端口"))
    for path in (authdeploy.STATE, authdeploy.BEFORE, authdeploy.ADMIN_KEY, authdeploy.NODE_KEY,
                 authdeploy.TOKEN_SALT, authdeploy.TLS_CRT, authdeploy.TLS_KEY, authdeploy.CONFIG):
        assert runner.modes[path] == 0o600
    assert runner.files[authdeploy.UNIT_PATH] == authdeploy.render_unit(9443, obfs=True)
    current = load(CONFIG, runner)
    assert current.authsync.url == "https://127.0.0.1:9443" and current.authsync.spki_sha256 == PIN
    assert current.authsync.enabled
    assert runner.files[authsync.KEY_PATH] == runner.files[authdeploy.NODE_KEY]
    assert runner.files[console_install.ADMIN_KEY] == runner.files[authdeploy.ADMIN_KEY]
    assert ("systemctl", "enable", "--now", "exitnode-authsync.timer") in commands(runner)
    assert ("systemctl", "restart", authdeploy.UNIT) in commands(runner)
    assert any(c[:2] == ("chmod", "-R") for c in commands(runner))
    exported = json.loads(runner.files[config.node.data_dir + "/export/server.json"])
    assert exported == {"server_url": "https://203.0.113.9:9443", "server_spki_sha256": PIN}
    assert clean(runner)
    assert all(runner.files[p].strip() not in output for p in (
        authdeploy.ADMIN_KEY, authdeploy.NODE_KEY, authdeploy.TOKEN_SALT))


def test_install_rerun_changes_nothing(host):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    before = dict(runner.files)
    runner.calls.clear()
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert not any(c[:2] == ("systemctl", "restart") or c[:3] == (
        "/usr/bin/python3", "-m", "venv") or c[:2] == ("openssl", "req") for c in commands(runner))
    assert runner.files == before
    assert not any(c[0] in ("write_file", "write_bytes", "replace") and
                   not c[1].endswith((".lock", "authsync.json.tmp")) for c in runner.calls)


def test_install_keeps_port_and_secrets(host):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner, port=9555) == 0
    before = [runner.files[p] for p in (authdeploy.ADMIN_KEY, authdeploy.NODE_KEY, authdeploy.TLS_CRT)]
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert json.loads(runner.files[authdeploy.STATE])["port"] == 9555
    assert before == [runner.files[p] for p in (
        authdeploy.ADMIN_KEY, authdeploy.NODE_KEY, authdeploy.TLS_CRT)]


def test_install_updates_program_when_source_changes(host):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    runner.calls.clear()
    runner.files[SOURCE + "/app.py"] = "# changed\n"
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert runner.files[authdeploy.APP + "/authserver/app.py"] == "# changed\n"
    assert ("systemctl", "restart", authdeploy.UNIT) in commands(runner)
    assert not any(c[:3] == ("/usr/bin/python3", "-m", "venv") for c in commands(runner))
    runner.calls.clear()
    runner.files[SOURCE + "/requirements-debian12.txt"] += "other==2\n"
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert any(c[:3] == ("/usr/bin/python3", "-m", "venv") for c in commands(runner))


def test_install_restarts_when_node_credentials_change(host):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    runner.files[service.SECRETS + "/hy2.crt"] = "changed certificate"
    runner.calls.clear()
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    calls = commands(runner)
    assert calls.index(("systemctl", "reset-failed", authdeploy.UNIT)) < calls.index(
        ("systemctl", "restart", authdeploy.UNIT))


def test_install_requires_replace_for_other_server(host, capsys):
    config, runner = host
    config = remote(config, runner)
    device.registry(config, runner).save([row(1)])
    before = dict(runner.files)
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "--replace" in capsys.readouterr().out
    assert runner.files == before
    assert authdeploy.install(config, CONFIG, runner, replace=True) == 0
    assert device.registry(config, runner).all()[0].revoked_at


def test_install_failed_update_restores_previous(host, capsys):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    old = runner.files[authdeploy.APP + "/authserver/app.py"]
    node_text = runner.files[CONFIG]
    runner.files[SOURCE + "/app.py"] = "# new broken app\n"
    runner.calls.clear()
    runner.health = False
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 1
    assert "已换回装之前的程序和配置" in capsys.readouterr().out
    assert runner.files[authdeploy.APP + "/authserver/app.py"] == old
    assert runner.files[CONFIG] == node_text and clean(runner)
    assert commands(runner).count(("systemctl", "restart", authdeploy.UNIT)) == 2


def test_install_recovers_interrupted_run(host):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    runner.replace(authdeploy.APP, authdeploy.APP + ".old")
    runner.replace(authdeploy.TLS_CRT, authdeploy.TLS_CRT + ".new.tmp")
    runner.calls.clear()
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert not any(c[:2] == ("openssl", "req") for c in commands(runner))
    assert json.loads(runner.files[authdeploy.STATE])["spki_sha256"] == PIN and clean(runner)


def test_install_refuses_unowned_files(host, capsys):
    config, runner = host
    runner.files[authdeploy.UNIT_PATH] = "foreign unit"
    before = dict(runner.files)
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "不是本命令装的" in capsys.readouterr().out
    assert runner.files == before


def test_install_refuses_bad_or_busy_port(host, capsys):
    config, runner = host
    before = dict(runner.files)
    for port in (80, 443, 8444):
        assert authdeploy.install(config, CONFIG, runner, port=port) == 1
        assert "端口须是" in capsys.readouterr().out
    runner.connections[("127.0.0.1", 9443)] = True
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "已被别的程序占用" in capsys.readouterr().out
    assert runner.files == before


def test_install_requires_node_and_source(host, capsys):
    config, runner = host
    live = runner.files.pop(service.LIVE)
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "节点还没装好" in capsys.readouterr().out
    runner.files[service.LIVE] = live
    runner.remove_tree(SOURCE)
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "不带鉴权服务" in capsys.readouterr().out


def test_install_host_required_and_validated(host, capsys):
    config, runner = host
    runner.public = False
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "未取得公网 IPv4" in capsys.readouterr().out
    for address in ("localhost", "127.0.0.1", "0.0.0.0", "224.0.0.1"):
        assert authdeploy.install(config, CONFIG, runner, host=address) == 1
        assert "--host 必须是 IPv4" in capsys.readouterr().out
    assert authdeploy.install(config, CONFIG, runner, host="203.0.113.7") == 0
    assert tomllib.loads(runner.files[authdeploy.CONFIG])["node"]["host"] == "203.0.113.7"
    assert json.loads(runner.files[config.node.data_dir + "/export/server.json"])[
        "server_url"] == "https://203.0.113.7:9443"


def test_install_dependency_failure_leaves_node_untouched(host, capsys):
    config, runner = host
    before = runner.files[CONFIG]
    runner.pip_ok = False
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "安装依赖失败" in capsys.readouterr().out
    assert runner.files[CONFIG] == before and authsync.KEY_PATH not in runner.files
    assert authdeploy.UNIT_PATH not in runner.files and clean(runner)
    runner.pip_ok = True
    assert authdeploy.install(config, CONFIG, runner) == 0


def test_install_health_failure_leaves_node_untouched(host, capsys):
    config, runner = host
    before = runner.files[CONFIG]
    runner.health = False
    assert authdeploy.install(config, CONFIG, runner) == 1
    assert "鉴权服务没有起来" in capsys.readouterr().out
    assert runner.files[CONFIG] == before and authsync.KEY_PATH not in runner.files


def test_remove_restores_disabled_authsync_and_revokes_invite_devices(host):
    config, runner = host
    original = runner.files[CONFIG]
    assert "enabled = false" in original
    assert authdeploy.install(config, CONFIG, runner) == 0
    device.registry(config, runner).save([row(1, "local"), row(2)])
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner) == 0
    assert runner.files[CONFIG] == original
    assert authsync.KEY_PATH not in runner.files and runner.files[console_install.ADMIN_KEY] == ""
    devices = device.registry(config, runner).all()
    assert devices[0].revoked_at is None and devices[1].revoked_at
    assert not runner.exists(authdeploy.ROOT) and not runner.exists(authdeploy.UNIT_PATH)
    assert config.node.data_dir + "/export/server.json" not in runner.files
    assert runner.exists(authdeploy.NODE_KEY)
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert json.loads(runner.files[authdeploy.STATE])["spki_sha256"] == PIN


def test_remove_restores_previous_remote_authsync(host, capsys):
    config, runner = host
    config = remote(config, runner)
    original = runner.files[CONFIG]
    assert authdeploy.install(config, CONFIG, runner) == 0
    device.registry(config, runner).save([row(2)])
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner) == 0
    assert runner.files[CONFIG] == original and runner.files[authsync.KEY_PATH] == "old-node-key\n"
    assert device.registry(config, runner).all()[0].revoked_at
    assert "下一轮同步会把它名下的设备放回来" in capsys.readouterr().out


def test_remove_leaves_foreign_authsync_alone(host, capsys):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    config = remote(config, runner)
    before = [runner.files[p] for p in (CONFIG, authsync.KEY_PATH, console_install.ADMIN_KEY)]
    assert authdeploy.remove(config, CONFIG, runner) == 0
    assert before == [runner.files[p] for p in (CONFIG, authsync.KEY_PATH, console_install.ADMIN_KEY)]
    assert "没有改动" in capsys.readouterr().out


def test_remove_rerun_after_failed_revoke(host):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    device.registry(config, runner).save([row(2)])
    runner.revoke_busy, runner.revoke_checks = True, 0
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner) == 1
    assert json.loads(runner.files[authdeploy.STATE])["removing"]
    runner.revoke_busy = False
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner) == 0
    assert device.registry(config, runner).all()[0].revoked_at


def test_remove_purge_and_not_installed(host, capsys):
    config, runner = host
    assert authdeploy.remove(config, CONFIG, runner) == 0
    assert "这台主机没有装鉴权服务。" in capsys.readouterr().out
    assert authdeploy.install(config, CONFIG, runner) == 0
    runner.mkdir(authdeploy.DATA_PRIVATE)
    runner.files[authdeploy.DATA_PRIVATE + "/database"] = "test"
    runner.symlink(authdeploy.DATA_PRIVATE, authdeploy.DATA_LINK)
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner, purge=True) == 0
    assert not runner.exists(authdeploy.SECRETS_DIR) and not runner.exists(authdeploy.DATA_PRIVATE)
    assert runner.readlink(authdeploy.DATA_LINK) is None
    runner.mkdir(authdeploy.SECRETS_DIR)
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner, purge=True) == 0
    assert "保留的数据库和密钥已删除" in capsys.readouterr().out


def test_status_reports_install(host, capsys):
    config, runner = host
    assert authdeploy.status(config, runner)["installed"] is False
    assert main(["authserver", "status"], runner) == 1
    assert "没有安装" in capsys.readouterr().out
    assert authdeploy.install(config, CONFIG, runner) == 0
    report = authdeploy.status(load(CONFIG, runner), runner)
    assert report["active"] and report["enabled"] and report["spki_sha256"] == PIN
    assert report["program"] == "same" and report["drift"] is False
    runner.files[SOURCE + "/app.py"] = "# changed"
    assert authdeploy.status(load(CONFIG, runner), runner)["program"] == "different"
    assert main(["authserver", "status"], runner) == 0
    assert "和当前节点程序带的不一致" in capsys.readouterr().out


def test_status_reports_node_drift(host, capsys):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    runner.files[service.SECRETS + "/hy2.crt"] = "new certificate"
    assert authdeploy.status(load(CONFIG, runner), runner)["drift"] is True
    assert main(["authserver", "status"], runner) == 1
    assert "已经变了" in capsys.readouterr().out
    assert authdeploy.install(load(CONFIG, runner), CONFIG, runner) == 0
    assert authdeploy.status(load(CONFIG, runner), runner)["drift"] is False
    assert main(["authserver", "status"], runner) == 0


def test_uninstall_refused_while_authserver_installed(host, capsys):
    config, runner = host
    assert authdeploy.install(config, CONFIG, runner) == 0
    before = dict(runner.files)
    assert main(["uninstall"], runner) == 1
    assert "exitnode authserver remove" in capsys.readouterr().out
    assert runner.files == before
    assert authdeploy.remove(load(CONFIG, runner), CONFIG, runner) == 0
    assert main(["uninstall"], runner) == 0


def test_cli_authserver_commands(host, capsys):
    _, runner = host
    assert main(["authserver", "install", "--replace", "--port", "9555", "--host",
                 "203.0.113.7"], runner) == 0
    capsys.readouterr()
    assert main(["authserver", "status", "--json"], runner) == 0
    assert json.loads(capsys.readouterr().out)["url"] == "https://203.0.113.7:9555"
    assert main(["authserver", "remove"], runner) == 0
