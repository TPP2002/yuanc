"""资源保底：只走内存执行器，不碰真实 systemd。"""

import json

import pytest
from exitnode import resguard
from exitnode.cli import main
from exitnode.config import ConfigError, load
from exitnode.manifest import Manifest
from exitnode.runner import CompletedResult, FakeRunner
from test_cli import CONFIG, EXAMPLE, fake

MANIFEST = "/var/lib/exitnode/manifest.json"
SLICE = "/etc/systemd/system/exitnode.slice"
MEMBERS = "/etc/systemd/system/exitnode-.service.d/50-exitnode-slice.conf"
PROXY = "/etc/systemd/system/exitnode-proxy.service.d/50-exitnode-resources.conf"
OURS = (SLICE, MEMBERS, PROXY)
LONG_RUNNING = ("exitnode-proxy.service", "exitnode-admin.service",
                "exitnode-console.service", "exitnode-authserver.service")
IS_ACTIVE = ("systemctl", "is-active", "exitnode-proxy.service")
RELOAD = ("systemctl", "daemon-reload")
TRY_RESTART = ("systemctl", "try-restart", *LONG_RUNNING)
RESTART = ("systemctl", "restart", "exitnode-proxy.service")
SHOW_PROXY = ("systemctl", "show", "exitnode-proxy.service", "-p", "Slice")
SHOW_SLICE = ("systemctl", "show", "exitnode.slice")
EFFECTIVE_PROXY = ("Slice=exitnode.slice\nMemoryMin=268435456\nMemorySwapMax=0\n"
                   "OOMScoreAdjust=-900\n")
EFFECTIVE_SLICE = "MemoryMin=402653184\nCPUWeight=500\n"


def runs(calls):
    return [c[1] for c in calls if c[0] == "run"]


def steps(runner):
    return Manifest(MANIFEST, runner).steps


def switch(runner, value):
    text = runner.files[CONFIG]
    assert "resource_guard = true" in text or "resource_guard = false" in text
    runner.files[CONFIG] = text.replace(
        "resource_guard = " + ("false" if value else "true"),
        "resource_guard = " + ("true" if value else "false"))


def old_node(*, tunnel="active\n"):
    """装的时候还没有这一步的节点：清单里没有「资源保底」，隧道服务在跑。"""
    runner = fake(pairing=True)
    switch(runner, False)
    assert main(["init"], runner) == 0
    assert not any(s["step"] == "资源保底" for s in steps(runner))
    switch(runner, True)
    runner.responses[IS_ACTIVE] = CompletedResult(out=tunnel)
    return runner


def test_guard_reserves_for_own_units_and_caps_nobody():
    assert set(resguard.FILES) == set(OURS)
    assert "\n[Slice]\nMemoryMin=384M\nCPUWeight=500\n" in resguard.FILES[SLICE]
    assert resguard.FILES[MEMBERS].endswith("\n[Service]\nSlice=exitnode.slice\n")
    assert resguard.FILES[PROXY].endswith(
        "\n[Service]\nMemoryMin=256M\nMemorySwapMax=0\nOOMScoreAdjust=-900\n")
    for text in resguard.FILES.values():
        assert text.startswith("# 由 exitnode init 写入")
        for cap in ("MemoryMax=", "MemoryHigh=", "CPUQuota=", "AllowedCPUs=", "TasksMax="):
            assert cap not in text
    # 只碰本项目名下的单元：一个自己的分组，加两处只对 exitnode- 开头服务生效的附加设置。
    for path in OURS:
        assert path.startswith("/etc/systemd/system/exitnode")
    assert resguard.LONG_RUNNING == LONG_RUNNING


def test_init_writes_guard_before_any_service_starts(capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    for path in OURS:
        assert runner.files[path] == resguard.FILES[path]
        assert runner.modes[path] == 0o644
    calls = runner.calls
    last_write = max(i for i, c in enumerate(calls) if c[0] == "write_file" and c[1] in OURS)
    first_start = min(i for i, c in enumerate(calls)
                      if c[0] == "run" and c[1][:3] == ("systemctl", "enable", "--now"))
    assert last_write < first_start
    assert any(last_write < i < first_start
               for i, c in enumerate(calls) if c[0] == "run" and c[1] == RELOAD)
    names = [s["step"] for s in steps(runner)]
    assert names.index("写入exitnode-watchdog.timer") < names.index("资源保底") < names.index(
        "重载服务定义")
    step = next(s for s in steps(runner) if s["step"] == "资源保底")
    assert step["undo"] == {"kind": "resguard", "path": SLICE}
    output = capsys.readouterr().out
    assert "资源保底：已完成" in output
    # 装的时候隧道服务还没起来，不需要也不应该去重启谁，也不报「重启了一次」。
    assert RESTART not in runs(calls) and "重启了一次" not in output


def test_second_init_changes_nothing_and_restarts_nothing():
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    runner.responses[IS_ACTIVE] = CompletedResult(out="active\n")
    boundary = len(runner.calls)
    assert main(["init"], runner) == 0
    later = runner.calls[boundary:]
    assert not any(c[0] == "write_file" and c[1] in OURS for c in later)
    assert not any(command[:2] in {("systemctl", "try-restart"), ("systemctl", "restart"),
                                   ("systemctl", "daemon-reload")} for command in runs(later))


def test_old_node_gets_guard_and_running_services_restart_once(capsys):
    runner = old_node()
    capsys.readouterr()
    boundary = len(runner.calls)
    assert main(["init"], runner) == 0
    later = runs(runner.calls[boundary:])
    for path in OURS:
        assert runner.files[path] == resguard.FILES[path]
    # 进新分组、换进程属性都要重启才生效：先重载定义，再把在跑的常驻服务重启一次，最后确认隧道服务还在。
    assert (later.index(IS_ACTIVE) < later.index(RELOAD) < later.index(TRY_RESTART)
            < len(later) - 1 - later[::-1].index(IS_ACTIVE))
    assert later.count(TRY_RESTART) == 1 and RESTART not in later
    assert [s["step"] for s in steps(runner)][-1] == "资源保底"
    output = capsys.readouterr().out
    assert "资源保底：已完成" in output
    assert "资源保底：设置已生效，在跑的常驻服务重启了一次，隧道会断几秒后自动重连" in output
    boundary = len(runner.calls)
    assert main(["init"], runner) == 0
    assert TRY_RESTART not in runs(runner.calls[boundary:])


def test_guard_takes_itself_off_when_tunnel_does_not_come_back(capsys):
    runner = old_node()
    runner.responses[IS_ACTIVE] = [CompletedResult(out="active\n"),
                                   CompletedResult(3, "failed\n"), CompletedResult(3, "failed\n")]
    capsys.readouterr()
    boundary = len(runner.calls)
    assert main(["init"], runner) == 1
    later = runs(runner.calls[boundary:])
    assert not any(path in runner.files for path in OURS)
    # 撤掉以后再重载、再拉起隧道服务，回到装这一步之前的样子。
    assert later.index(TRY_RESTART) < later.index(RESTART)
    assert RELOAD in later[later.index(TRY_RESTART):later.index(RESTART)]
    output = capsys.readouterr().out
    assert "资源保底装上后隧道服务没有起来" in output and "已撤掉" in output
    step = next(s for s in steps(runner) if s["step"] == "资源保底")
    assert step["done_at"] is None
    assert main(["rollback"], runner) == 0


def test_dropin_file_names_differ_so_none_is_shadowed():
    # systemd 的规矩：更具体的目录里的同名文件，盖掉前缀目录里的那一份。
    # 真 systemd 上实测过同名的后果：隧道服务读不到「进分组」那份，留在 system.slice。
    from exitnode.console import install as console_install

    names = [path.rsplit("/", 1)[1]
             for path in (resguard.MEMBER_DROPIN, resguard.PROXY_DROPIN, console_install.DROPIN)]
    assert len(set(names)) == 3


def test_guard_takes_itself_off_when_reload_fails(capsys):
    runner = old_node()
    runner.responses[RELOAD] = CompletedResult(1)
    capsys.readouterr()
    assert main(["init"], runner) == 1
    assert not any(path in runner.files for path in OURS)
    assert "资源保底的设置没能生效" in capsys.readouterr().out


def test_switch_off_removes_guard_and_leaves_no_check_layer(capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    runner.responses[IS_ACTIVE] = CompletedResult(out="active\n")
    switch(runner, False)
    capsys.readouterr()
    boundary = len(runner.calls)
    assert main(["init"], runner) == 0
    later = runs(runner.calls[boundary:])
    assert not any(path in runner.files for path in OURS)
    assert later.index(RELOAD) < later.index(TRY_RESTART)
    assert "资源保底：开关已关，已撤掉设置" in capsys.readouterr().out
    boundary = len(runner.calls)
    assert main(["init"], runner) == 0
    assert TRY_RESTART not in runs(runner.calls[boundary:])
    capsys.readouterr()
    main(["check", "--json"], runner)
    assert not any(x["layer"] == "resources" for x in json.loads(capsys.readouterr().out)["layers"])
    # 开关再打开，重跑安装就装回来。
    switch(runner, True)
    assert main(["init"], runner) == 0
    assert all(runner.files[path] == resguard.FILES[path] for path in OURS)


def test_switch_off_from_the_start_touches_nothing(capsys):
    runner = fake(pairing=True)
    switch(runner, False)
    assert main(["init"], runner) == 0
    assert not any(path in runner.files for path in OURS)
    assert not any(s["step"] == "资源保底" for s in steps(runner))
    assert TRY_RESTART not in runs(runner.calls)
    assert "资源保底" not in capsys.readouterr().out


@pytest.mark.parametrize("command", ["rollback", "uninstall"])
def test_removal_deletes_files_and_directories_then_reloads(command):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    boundary = len(runner.calls)
    assert main([command], runner) == 0
    undo = runner.calls[boundary:]
    assert not any(path in runner.files for path in OURS)
    assert not any(d.startswith(("/etc/systemd/system/exitnode-.service.d",
                                 "/etc/systemd/system/exitnode-proxy.service.d"))
                   for d in runner.directories)
    last_remove = max(i for i, c in enumerate(undo) if c[0] == "remove" and c[1] in OURS)
    assert any(i > last_remove for i, c in enumerate(undo) if c[0] == "run" and c[1] == RELOAD)
    assert not any(s["step"] == "资源保底" for s in steps(runner))


def test_removal_keeps_someone_elses_dropin_in_same_directory():
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    override = "/etc/systemd/system/exitnode-proxy.service.d/override.conf"
    runner.files[override] = "[Service]\nLimitNOFILE=65536\n"
    assert main(["rollback"], runner) == 0
    assert runner.files[override] == "[Service]\nLimitNOFILE=65536\n"
    assert not any(path in runner.files for path in OURS)


@pytest.mark.parametrize("path", OURS)
def test_foreign_file_is_neither_claimed_nor_removed(path, capsys):
    runner = fake(pairing=True)
    runner.files[path] = "FOREIGN"
    assert main(["init"], runner) == 1
    assert "已有同名资源设置文件未在本安装清单中" in capsys.readouterr().out
    assert main(["rollback"], runner) == 0
    assert runner.files[path] == "FOREIGN"
    assert not any(other in runner.files for other in OURS if other != path)


@pytest.mark.parametrize("undo", [
    {"kind": "resguard", "path": "/etc/systemd/system/user.slice"},
    {"kind": "resguard", "path": SLICE, "x": 1},
    {"kind": "resguard"},
])
def test_manifest_rejects_other_resguard_targets(undo):
    runner = FakeRunner(files={MANIFEST: json.dumps({"steps": [{
        "step": "资源保底", "action": "资源保底", "target": SLICE,
        "undo": undo, "done_at": "2026-12-11T00:00:00+00:00"}]})})
    with pytest.raises(ValueError, match="安装清单损坏"):
        Manifest(MANIFEST, runner)
    with pytest.raises(ValueError, match="只允许撤回本项目的资源设置文件"):
        Manifest._validate_undo(undo)


def test_config_switch_type_and_default():
    wrong = EXAMPLE.replace("resource_guard = true", 'resource_guard = "yes"')
    with pytest.raises(ConfigError, match="node.resource_guard.*类型"):
        load(CONFIG, FakeRunner(files={CONFIG: wrong}))
    assert load(CONFIG, FakeRunner(files={CONFIG: EXAMPLE})).node.resource_guard is True
    omitted = "\n".join(line for line in EXAMPLE.splitlines()
                        if not line.startswith("resource_guard ="))
    assert "resource_guard =" not in omitted
    assert load(CONFIG, FakeRunner(files={CONFIG: omitted})).node.resource_guard is True


def effective(runner, proxy=EFFECTIVE_PROXY, group=EFFECTIVE_SLICE):
    runner.responses[SHOW_PROXY] = CompletedResult(out=proxy)
    runner.responses[SHOW_SLICE] = CompletedResult(out=group)


def layer(runner, capsys):
    capsys.readouterr()
    main(["check", "--json"], runner)
    return next(x for x in json.loads(capsys.readouterr().out)["layers"]
                if x["layer"] == "resources")


def test_check_layer_reads_back_what_systemd_applied(capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    effective(runner)
    assert layer(runner, capsys) == {
        "layer": "resources", "name": "资源保底", "result": "通过",
        "reason": "隧道服务在本项目资源分组里，内存保底和处理器权重已生效"}
    sent = runs(runner.calls)
    assert ("systemctl", "show", "exitnode-proxy.service", "-p", "Slice", "-p", "MemoryMin",
            "-p", "MemorySwapMax", "-p", "OOMScoreAdjust") in sent
    assert ("systemctl", "show", "exitnode.slice", "-p", "MemoryMin", "-p", "CPUWeight") in sent


@pytest.mark.parametrize("proxy,group", [
    (EFFECTIVE_PROXY.replace("exitnode.slice", "system.slice"), EFFECTIVE_SLICE),
    (EFFECTIVE_PROXY.replace("OOMScoreAdjust=-900", "OOMScoreAdjust=0"), EFFECTIVE_SLICE),
    (EFFECTIVE_PROXY.replace("MemoryMin=268435456", "MemoryMin=0"), EFFECTIVE_SLICE),
    (EFFECTIVE_PROXY.replace("MemorySwapMax=0", "MemorySwapMax=infinity"), EFFECTIVE_SLICE),
    (EFFECTIVE_PROXY, "MemoryMin=0\nCPUWeight=[not set]\n"),
    ("", ""),
])
def test_check_layer_fails_until_settings_take_effect(proxy, group, capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    effective(runner, proxy, group)
    value = layer(runner, capsys)
    assert value["result"] == "失败"
    assert value["reason"] == ("资源保底已写入但还没生效，请重启隧道服务"
                               "（systemctl restart exitnode-proxy.service）")


def test_check_layer_tells_old_node_to_rerun_init(capsys):
    runner = old_node()
    effective(runner, EFFECTIVE_PROXY.replace("exitnode.slice", "system.slice"), "")
    value = layer(runner, capsys)
    assert value["result"] == "失败"
    assert value["reason"] == "资源保底没有装上，请重跑 exitnode init"


def test_check_layer_survives_command_failure(capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    runner.responses[SHOW_PROXY] = OSError("读不到")
    assert layer(runner, capsys)["result"] == "失败"
