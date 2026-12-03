"""节点安装把 TCP 拥塞算法设为 BBR：只走内存执行器，不碰真实 sysctl。"""

import json

import pytest
from exitnode import tcptune
from exitnode.cli import main
from exitnode.config import ConfigError, load
from exitnode.manifest import Manifest
from exitnode.runner import CompletedResult, FakeRunner
from test_cli import CONFIG, EXAMPLE, fake

MANIFEST = "/var/lib/exitnode/manifest.json"
APPLY = ("sysctl", "-q", "-p", tcptune.DROPIN)
RESTORE = ("sysctl", "-q", "-w", "net.ipv4.tcp_congestion_control=cubic")


def runs(calls):
    return [c[1] for c in calls if c[0] == "run"]


def steps(runner):
    return Manifest(MANIFEST, runner).steps


def test_init_writes_dropin_between_tunnel_and_recover(capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    assert runner.files[tcptune.DROPIN] == tcptune.CONTENT
    assert runner.modes[tcptune.DROPIN] == 0o644
    commands = runs(runner.calls)
    assert ("modprobe", "tcp_bbr") in commands
    assert APPLY in commands
    assert commands.index(("modprobe", "tcp_bbr")) < commands.index(APPLY)
    names = [s["step"] for s in steps(runner)]
    assert names.index("启用隧道服务") < names.index(tcptune.STEP) < names.index("启用更新收尾服务")
    step = next(s for s in steps(runner) if s["step"] == tcptune.STEP)
    assert step["undo"] == {"kind": "sysctl", "path": tcptune.DROPIN}
    assert "传输算法：已完成" in capsys.readouterr().out


def test_second_init_does_not_repeat_bbr_commands():
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    content = runner.files[tcptune.DROPIN]
    boundary = len(runner.calls)
    assert main(["init"], runner) == 0
    later = runs(runner.calls[boundary:])
    assert not any(command[0] in {"modprobe", "sysctl"} for command in later)
    assert runner.files[tcptune.DROPIN] == content


@pytest.mark.parametrize("command", ["rollback", "uninstall"])
def test_removal_restores_cubic_before_deleting_dropin(command):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    boundary = len(runner.calls)
    assert main([command], runner) == 0
    undo = runner.calls[boundary:]
    assert RESTORE in runs(undo)
    assert undo.index(("run", RESTORE, True, None)) < undo.index(("remove", tcptune.DROPIN))
    assert tcptune.DROPIN not in runner.files


def test_restore_failure_keeps_file_and_step(capsys):
    runner = fake(pairing=True)
    assert main(["init"], runner) == 0
    runner.responses[("sysctl", "-q", "-w")] = CompletedResult(1)
    capsys.readouterr()
    assert main(["rollback"], runner) == 1
    assert runner.files[tcptune.DROPIN] == tcptune.CONTENT
    assert [s["step"] for s in steps(runner)] == [tcptune.STEP]
    summary = json.loads(capsys.readouterr().out)
    assert summary["failed"] == [{"step": tcptune.STEP, "reason": "撤回失败，请重试"}]


def test_kernel_without_bbr_skips_with_notice(capsys):
    runner = fake(pairing=True)
    runner.files[tcptune.AVAILABLE] = "reno cubic\n"
    assert main(["init"], runner) == 0
    assert "传输算法：内核没有 BBR，保持系统默认，跳过" in capsys.readouterr().out
    assert tcptune.DROPIN not in runner.files
    assert APPLY not in runs(runner.calls)
    assert not any(s["step"] == tcptune.STEP for s in steps(runner))


def test_switch_off_skips_entirely(capsys):
    runner = fake(pairing=True)
    runner.files[CONFIG] = runner.files[CONFIG].replace("tcp_bbr = true", "tcp_bbr = false")
    assert main(["init"], runner) == 0
    assert not any(command[0] in {"modprobe", "sysctl"} for command in runs(runner.calls))
    assert tcptune.DROPIN not in runner.files
    assert not any(s["step"] == tcptune.STEP for s in steps(runner))
    assert "传输算法" not in capsys.readouterr().out


def test_foreign_dropin_is_neither_claimed_nor_removed(capsys):
    runner = fake(pairing=True)
    runner.files[tcptune.DROPIN] = "FOREIGN"
    assert main(["init"], runner) == 1
    assert "已有同名系统设置文件未在本安装清单中" in capsys.readouterr().out
    assert main(["rollback"], runner) == 0
    assert runner.files[tcptune.DROPIN] == "FOREIGN"


@pytest.mark.parametrize("undo", [
    {"kind": "sysctl", "path": "/etc/sysctl.d/99-other.conf"},
    {"kind": "sysctl", "path": tcptune.DROPIN, "x": 1},
])
def test_manifest_rejects_other_sysctl_targets(undo):
    runner = FakeRunner(files={MANIFEST: json.dumps({"steps": [{
        "step": tcptune.STEP, "action": tcptune.STEP, "target": tcptune.DROPIN,
        "undo": undo, "done_at": "2026-12-04T00:00:00+00:00"}]})})
    with pytest.raises(ValueError, match="安装清单损坏"):
        Manifest(MANIFEST, runner)
    with pytest.raises(ValueError, match="只允许撤回本项目的系统设置文件"):
        Manifest._validate_undo(undo)


def test_config_switch_type_and_default():
    wrong = EXAMPLE.replace('tcp_bbr = true', 'tcp_bbr = "yes"')
    with pytest.raises(ConfigError, match="node.tcp_bbr.*类型"):
        load(CONFIG, FakeRunner(files={CONFIG: wrong}))
    assert load(CONFIG, FakeRunner(files={CONFIG: EXAMPLE})).node.tcp_bbr is True
    omitted = "\n".join(line for line in EXAMPLE.splitlines()
                        if not line.startswith(("tcp_bbr =", "# 节点发数据用 BBR")))
    assert "tcp_bbr" not in omitted
    assert load(CONFIG, FakeRunner(files={CONFIG: omitted})).node.tcp_bbr is True
