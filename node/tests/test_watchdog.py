"""所有主机交互均为 FakeRunner；时钟固定，不等待、不访问真实系统。"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from exitnode.config import load
from exitnode.runner import CompletedResult, RunnerError
from exitnode.service import LIVE
from exitnode.watchdog import check, probes, state, tick
from exitnode.watchdog.ladder import LAST_GOOD, Action, decide, execute
from test_cli import CONFIG, fake

NOW = datetime(2026, 10, 22, 0, 0, tzinfo=UTC)
RESTART = ("systemctl", "restart", "exitnode-proxy.service")
REBOOT = ("systemctl", "reboot")


def setup():
    runner = fake(pairing=True)
    config = load(CONFIG, runner)
    runner.responses[("systemctl", "is-active", "exitnode-proxy.service")] = CompletedResult(out="active\n")
    runner.responses[("ss", "-ltnH")] = CompletedResult(out="LISTEN 0 128 *:443 *:*\n")
    runner.responses[("ss", "-lunH")] = CompletedResult(out="UNCONN 0 0 [::]:24443 [::]:*\n")
    runner.files[LIVE] = '{"password":"SECRET-PASSWORD","uuid":"test-identity"}'
    return config, runner


def commands(runner):
    return [c[1] for c in runner.calls if c[0] == "run"]


def run_at(config, runner, minutes=0):
    return tick(config, runner, lambda: NOW + timedelta(minutes=minutes))


def broken(runner, layer="L-proxy"):
    if layer == "L-link":
        runner.responses[("ip", "-j", "route")] = CompletedResult(out="[]")
    elif layer == "L-upstream":
        runner.connections.clear()
    elif layer == "L-proxy":
        runner.responses[("systemctl", "is-active", "exitnode-proxy.service")] = CompletedResult(3, "inactive")
    elif layer == "L-listen":
        runner.responses[("ss", "-ltnH")] = CompletedResult(out="")
    elif layer == "L-public":
        runner.responses[("curl",)] = CompletedResult(1)


def exhausted(config, runner, *, rollback=False):
    value = state.fresh()
    value.update(state="degraded", consecutive_failures=9,
                 first_failure_at=(NOW - timedelta(minutes=10)).isoformat(),
                 restart_times=[NOW.isoformat()] * 3, restart_count_window=3,
                 rollback_attempted=rollback)
    state.save(config, runner, value, NOW)
    return value


def test_normal_snapshot_changes_only_and_resets_failures():
    config, runner = setup()
    value = exhausted(config, runner)
    assert run_at(config, runner) == 0
    saved = state.read(config, runner)
    assert saved["state"] == "normal" and saved["consecutive_failures"] == 0
    assert saved["first_failure_at"] is None and saved["last_ok_at"] == NOW.isoformat()
    assert saved["restart_times"] == value["restart_times"]  # 恢复成功也不洗掉频率历史。
    assert runner.files[LAST_GOOD] == runner.files[LIVE]
    assert runner.modes[LAST_GOOD] == runner.modes[state.path(config)] == 0o600
    def writes():
        return [c for c in runner.calls if c[:2] == ("write_file", LAST_GOOD + ".tmp")]
    assert len(writes()) == 1
    assert run_at(config, runner, 1) == 0
    assert len(writes()) == 1
    runner.files[LIVE] = '{"password":"CHANGED"}'
    assert run_at(config, runner, 2) == 0
    assert len(writes()) == 2 and runner.files[LAST_GOOD] == runner.files[LIVE]
    assert "SECRET-PASSWORD" not in runner.files[state.path(config)]
    assert "test-identity" not in runner.files[state.path(config)]
    assert state.path(config) + ".tmp" not in runner.files


def test_first_tick_reprobes_once_and_recovery_can_succeed():
    config, runner = setup()
    runner.responses[("systemctl", "is-active", "exitnode-proxy.service")] = [
        CompletedResult(3), CompletedResult(out="active")]
    assert run_at(config, runner) == 0
    assert commands(runner).count(("ip", "-j", "route")) == 2
    assert [a["action"] for a in state.read(config, runner)["actions"]] == ["reprobe"]
    assert RESTART not in commands(runner)


@pytest.mark.parametrize("layer", ["L-proxy", "L-listen"])
def test_first_three_failures_wait_and_fourth_restarts_only_proxy(layer):
    config, runner = setup()
    broken(runner, layer)
    for minute in range(3):
        assert run_at(config, runner, minute) == 1
        assert RESTART not in commands(runner)
        assert state.read(config, runner)["consecutive_failures"] == minute + 1
    assert commands(runner).count(("ip", "-j", "route")) == 4
    assert run_at(config, runner, 3) == 1
    assert commands(runner).count(RESTART) == 1
    assert LAST_GOOD not in runner.files
    assert state.read(config, runner)["actions"][-1]["action"] == "restart_service"


def test_fast_ticks_do_not_advance_failure_minutes_or_bypass_backoff():
    config, runner = setup()
    broken(runner)
    for _ in range(8):
        assert run_at(config, runner) == 1
    assert state.read(config, runner)["consecutive_failures"] == 1
    assert RESTART not in commands(runner)
    for minute in (1, 2, 3, 4, 5, 6):
        run_at(config, runner, minute)
    assert commands(runner).count(RESTART) == 3
    # 第二次后的等待时间为两分钟；第三次后四分钟。
    restarts = [a for a in state.read(config, runner)["actions"] if a["action"] == "restart_service"]
    assert [a["at"] for a in restarts] == [(NOW + timedelta(minutes=m)).isoformat() for m in (3, 4, 6)]


def test_fourth_plain_restart_is_rejected_and_window_expires():
    config, runner = setup()
    value = state.fresh()
    for minute in (0, 1, 2, 3):
        execute(Action("restart_service", value, NOW + timedelta(minutes=minute), "测试"), runner, config)
    assert commands(runner).count(RESTART) == 3
    assert value["restart_count_window"] == 3
    assert value["actions"][-1]["action"] == "wait"
    execute(Action("restart_service", value, NOW + timedelta(hours=1), "测试"), runner, config)
    assert commands(runner).count(RESTART) == 4
    assert value["restart_count_window"] == 3


def test_exhausted_plain_budget_rolls_back_immediately_with_independent_restart():
    config, runner = setup()
    broken(runner)
    value = exhausted(config, runner)
    value["next_action_at"] = (NOW + timedelta(minutes=4)).isoformat()
    state.save(config, runner, value, NOW)
    runner.files[LAST_GOOD] = "LAST-GOOD-CONTENT"
    assert run_at(config, runner) == 1
    assert runner.files[LIVE] == "LAST-GOOD-CONTENT"
    calls = runner.calls
    validation = next(i for i, c in enumerate(calls) if c[0] == "run" and c[1] ==
                      (config.proxy.binary, "check", "-c", LIVE + ".watchdog.tmp"))
    replacement = next(i for i, c in enumerate(calls) if c[:3] ==
                       ("replace", LIVE + ".watchdog.tmp", LIVE))
    restart = next(i for i, c in enumerate(calls) if c[0] == "run" and c[1] == RESTART)
    assert validation < replacement < restart
    assert runner.modes[LIVE] == 0o640
    assert runner.owners[LIVE] == ("root", "exitnode")
    saved = state.read(config, runner)
    assert saved["last_rollback_at"] == NOW.isoformat()
    assert saved["restart_count_window"] == 3
    assert saved["actions"][-1]["action"] == "rollback_config"
    assert run_at(config, runner, 1) == 2
    assert state.read(config, runner)["state"] == "manual"
    assert commands(runner).count(RESTART) == 1


def test_bad_rollback_check_never_touches_live_or_restarts():
    config, runner = setup()
    broken(runner)
    exhausted(config, runner)
    runner.files[LAST_GOOD] = "BAD"
    original = runner.files[LIVE]
    runner.responses[(config.proxy.binary, "check", "-c", LIVE + ".watchdog.tmp")] = CompletedResult(1, err="password=HIDDEN-SECRET")
    assert run_at(config, runner) == 2
    assert runner.files[LIVE] == original
    assert RESTART not in commands(runner)
    assert LIVE + ".watchdog.tmp" not in runner.files
    assert "HIDDEN-SECRET" not in runner.files[state.path(config)]


def test_second_rollback_in_six_hours_is_rejected_even_after_recovery():
    config, runner = setup()
    runner.files[LAST_GOOD] = "GOOD"
    value = state.fresh()
    execute(Action("rollback_config", value, NOW, "测试"), runner, config)
    assert run_at(config, runner, 1) == 0
    value = state.read(config, runner)
    execute(Action("rollback_config", value, NOW + timedelta(hours=5, minutes=59), "测试"), runner, config)
    assert commands(runner).count(RESTART) == 1
    assert value["state"] == "manual"
    execute(Action("rollback_config", value, NOW + timedelta(hours=6), "测试"), runner, config)
    assert commands(runner).count(RESTART) == 2


def test_missing_last_good_goes_manual_without_rollback():
    config, runner = setup()
    broken(runner)
    exhausted(config, runner)
    assert run_at(config, runner) == 2
    assert "没有上次可用配置" in state.read(config, runner)["reason"]
    assert RESTART not in commands(runner)
    assert not any(a["action"] == "rollback_config" for a in state.read(config, runner)["actions"])


@pytest.mark.parametrize("layer", ["L-link", "L-upstream", "L-proxy", "L-listen"])
def test_manual_29_no_reboot_30_reboot_and_record_precedes_command(layer):
    config, runner = setup()
    broken(runner, layer)
    value = state.fresh()
    value.update(state="manual", consecutive_failures=20, first_failure_at=NOW.isoformat())
    state.save(config, runner, value, NOW)
    assert run_at(config, runner, 29) == 2
    assert REBOOT not in commands(runner)
    assert run_at(config, runner, 30) == 2
    assert commands(runner).count(REBOOT) == 1
    reboot_index = next(i for i, c in enumerate(runner.calls) if c[0] == "run" and c[1] == REBOOT)
    preceding = runner.calls[:reboot_index]
    write = [c for c in preceding if c[:2] == ("write_file", state.path(config) + ".tmp")][-1]
    assert json.loads(write[2])["last_reboot_at"] == (NOW + timedelta(minutes=30)).isoformat()
    assert preceding[-1] == ("replace", state.path(config) + ".tmp", state.path(config))
    assert run_at(config, runner, 389) == 2
    assert commands(runner).count(REBOOT) == 1
    assert run_at(config, runner, 390) == 2
    assert commands(runner).count(REBOOT) == 2
    assert RESTART not in commands(runner)


@pytest.mark.parametrize("layer", ["L-link", "L-upstream"])
def test_network_failure_never_restarts_services_but_reaches_manual(layer):
    config, runner = setup()
    broken(runner, layer)
    for minute in range(4):
        assert run_at(config, runner, minute) == (1 if minute < 3 else 2)
    assert run_at(config, runner, 30) == 2
    assert REBOOT in commands(runner) and RESTART not in commands(runner)
    assert not any(cmd[0] == "curl" for cmd in commands(runner))


def test_reboot_disabled_and_nonmanual_cannot_reboot():
    config, runner = setup()
    broken(runner)
    value = state.fresh()
    value.update(state="manual", first_failure_at=NOW.isoformat(), consecutive_failures=30)
    state.save(config, runner, value, NOW)
    config.watchdog.reboot_enabled = False
    assert run_at(config, runner, 1200) == 2
    assert REBOOT not in commands(runner)
    config.watchdog.reboot_enabled = True
    value["state"] = "degraded"
    execute(Action("reboot", value, NOW + timedelta(days=1), "测试"), runner, config)
    assert REBOOT not in commands(runner)


def test_public_failure_only_degrades_even_after_thirty_minutes():
    config, runner = setup()
    broken(runner, "L-public")
    for minute in (0, 1, 2, 3, 30, 360, 999):
        assert run_at(config, runner, minute) == 1
    assert RESTART not in commands(runner) and REBOOT not in commands(runner)
    assert state.read(config, runner)["state"] == "degraded"
    assert LAST_GOOD not in runner.files


@pytest.mark.parametrize("result", [CompletedResult(127), RunnerError("命令不存在")])
def test_missing_ss_is_unknown_and_not_failure(result):
    config, runner = setup()
    runner.responses[("ss", "-ltnH")] = result
    runner.responses[("ss", "-lunH")] = result
    assert run_at(config, runner) == 0
    rows = state.read(config, runner)["probes"]
    assert next(p for p in rows if p["layer"] == "L-listen")["result"] == "未知"


def test_listener_matches_local_port_not_peer_or_suffix():
    config, runner = setup()
    runner.responses[("ss", "-ltnH")] = CompletedResult(out="LISTEN 0 128 *:1443 *:443\n")
    assert next(p for p in probes.probe(config, runner) if p["layer"] == "L-listen")["result"] == "失败"


def test_proxy_requires_active_text_and_valid_check():
    config, runner = setup()
    runner.responses[("systemctl", "is-active", "exitnode-proxy.service")] = CompletedResult(out="inactive")
    assert run_at(config, runner) == 1
    assert LAST_GOOD not in runner.files
    runner.responses[("systemctl", "is-active", "exitnode-proxy.service")] = CompletedResult(out="active")
    runner.responses[(config.proxy.binary, "check", "-c", LIVE)] = CompletedResult(1)
    assert run_at(config, runner, 1) == 1
    assert LAST_GOOD not in runner.files


@pytest.mark.parametrize("content", ["{bad", "[]", '{"state":"normal"}'])
def test_corrupt_state_rebuilt_and_recorded_without_resetting_limits(content):
    config, runner = setup()
    broken(runner)
    runner.files[state.path(config)] = content
    assert run_at(config, runner) == 2
    value = state.read(config, runner)
    assert any(a["action"] == "rebuild_state" for a in value["actions"])
    assert value["restart_count_window"] == 3
    assert RESTART not in commands(runner) and REBOOT not in commands(runner)


def test_action_history_capped_redacted_and_does_not_lose_limits():
    config, runner = setup()
    value = exhausted(config, runner)
    for index in range(60):
        state.record(value, "wait", NOW, f"password=DO-NOT-LEAK-{index}")
    state.save(config, runner, value, NOW)
    value = state.read(config, runner)
    assert len(value["actions"]) == 50 and "DO-NOT-LEAK" not in runner.files[state.path(config)]
    execute(Action("restart_service", value, NOW, "测试"), runner, config)
    assert RESTART not in commands(runner)


def test_state_write_failure_prevents_reboot(monkeypatch):
    config, runner = setup()
    value = state.fresh()
    value.update(state="manual", first_failure_at=(NOW - timedelta(hours=1)).isoformat())

    def fail(source, target):
        raise OSError("磁盘写入失败")

    monkeypatch.setattr(runner, "replace", fail)
    with pytest.raises(OSError):
        execute(Action("reboot", value, NOW, "测试"), runner, config)
    assert REBOOT not in commands(runner)


@pytest.mark.parametrize("unit", ["ssh.service", "exitnode-foreign.service", "--all"])
def test_only_explicit_project_services_can_restart(unit):
    config, runner = setup()
    with pytest.raises(ValueError):
        execute(Action("restart_service", state.fresh(), NOW, "测试", unit), runner, config)
    assert not commands(runner)


def test_disabled_tick_has_no_side_effects():
    config, runner = setup()
    config.watchdog.enabled = False
    before = list(runner.calls)
    assert run_at(config, runner) == 0
    assert runner.calls == before


def test_check_requires_timer_fresh_record_and_no_start_limit():
    config, runner = setup()
    runner.responses[("systemctl", "is-active", "exitnode-watchdog.timer")] = CompletedResult(out="active")
    assert check(config, runner, lambda: NOW)["result"] == "失败"
    state.save(config, runner, state.fresh(), NOW)
    assert check(config, runner, lambda: NOW + timedelta(minutes=9, seconds=59))["result"] == "通过"
    stale = check(config, runner, lambda: NOW + timedelta(minutes=10))
    assert stale["result"] == "失败"
    assert "十分钟" in stale["reason"]
    assert check(config, runner, lambda: NOW - timedelta(seconds=1))["result"] == "失败"
    result_command = ("systemctl", "show", "exitnode-watchdog.service", "-p", "Result", "--value")
    runner.responses[result_command] = CompletedResult(out="start-limit-hit\n")
    limited = check(config, runner, lambda: NOW)
    assert limited["result"] == "失败"
    assert "启动频率限制" in limited["reason"]
    runner.responses[result_command] = CompletedResult(out="success\n")
    assert check(config, runner, lambda: NOW)["result"] == "通过"
    runner.responses[("systemctl", "is-active", "exitnode-watchdog.timer")] = CompletedResult(3, "inactive")
    assert check(config, runner, lambda: NOW)["result"] == "失败"


def test_decision_rejects_second_rollback_and_plain_restart_respects_window():
    config, runner = setup()
    broken(runner)
    value = exhausted(config, runner)
    value["last_rollback_at"] = (NOW - timedelta(hours=5)).isoformat()
    assert decide(value, probes.probe(config, runner), NOW, config).name == "manual"
    value["last_rollback_at"] = (NOW - timedelta(hours=6)).isoformat()
    assert decide(value, probes.probe(config, runner), NOW, config).name == "rollback_config"


def test_listener_uses_configured_reality_port():
    from dataclasses import replace
    config, runner = setup()
    config = replace(config, proxy=replace(config.proxy, reality_port=14443))
    assert next(p for p in probes.probe(config, runner) if p["layer"] == "L-listen")["result"] == "失败"
    runner.responses[("ss", "-ltnH")] = CompletedResult(out="LISTEN 0 128 *:14443 *:*\n")
    assert next(p for p in probes.probe(config, runner) if p["layer"] == "L-listen")["result"] == "通过"


def last_good_fixture():
    devices = [{"device_id": "保留设备", "uuid": "保留凭据", "revoked_at": None},
               {"device_id": "吊销设备", "uuid": "吊销凭据", "revoked_at": "已吊销"}]
    config = {"inbounds": [
        {"users": [{"uuid": d["uuid"]} for d in devices]},
        {"users": [{"name": d["device_id"], "password": "测试密码"} for d in devices]},
    ]}
    return json.dumps(config, ensure_ascii=False), json.dumps(devices, ensure_ascii=False)


@pytest.mark.parametrize("missing", [False, True])
def test_rollback_prunes_before_check_replace_and_restart(missing):
    from exitnode.service import SECRETS

    config, runner = setup()
    broken(runner)
    exhausted(config, runner)
    text, devices = last_good_fixture()
    runner.files[LAST_GOOD] = text
    if not missing:
        runner.files[SECRETS + "/devices.json"] = devices
    assert run_at(config, runner) == 1
    written = next(c[2] for c in runner.calls
                   if c[:2] == ("write_file", LIVE + ".watchdog.tmp"))
    assert written == runner.files[LIVE]
    users = [row["users"] for row in json.loads(written)["inbounds"]]
    assert users == ([[], []] if missing else [
        [{"uuid": "保留凭据"}], [{"name": "保留设备", "password": "测试密码"}]])
    check_cmd = (config.proxy.binary, "check", "-c", LIVE + ".watchdog.tmp")
    checked = next(i for i, c in enumerate(runner.calls) if c[:2] == ("run", check_cmd))
    replaced = runner.calls.index(("replace", LIVE + ".watchdog.tmp", LIVE))
    restarted = next(i for i, c in enumerate(runner.calls) if c[:2] == ("run", RESTART))
    assert checked < replaced < restarted
    # 线上配置保持 0640 root:exitnode，属主在校验通过后、替换之前设好。
    chowned = runner.calls.index(("chown", LIVE + ".watchdog.tmp", "root", "exitnode"))
    assert checked < chowned < replaced
    assert runner.modes[LIVE] == 0o640
    assert runner.owners[LIVE] == ("root", "exitnode")
    assert f"已剔除 {4 if missing else 2} 条" in state.read(config, runner)["reason"]
    for secret in ("保留设备", "保留凭据", "吊销设备", "吊销凭据", "测试密码"):
        assert secret not in runner.files[state.path(config)]


@pytest.mark.parametrize("devices", ["损坏登记表", b"\xff"])
def test_rollback_corrupt_registry_refuses_without_touching_live(devices):
    from exitnode.service import SECRETS

    config, runner = setup()
    broken(runner)
    exhausted(config, runner)
    runner.files[LAST_GOOD], _ = last_good_fixture()
    runner.files[SECRETS + "/devices.json"] = devices
    original = runner.files[LIVE]
    assert run_at(config, runner) == 2
    saved = state.read(config, runner)
    assert saved["state"] == "manual"
    assert saved["reason"] == "设备登记表损坏，无法核对上次可用配置，请联系维护人员"
    assert runner.files[LIVE] == original
    assert RESTART not in commands(runner)
    assert not any(c[:2] == ("write_file", LIVE + ".watchdog.tmp") for c in runner.calls)


def test_pruned_rollback_still_requires_check_before_changing_live():
    from exitnode.service import SECRETS

    config, runner = setup()
    broken(runner)
    exhausted(config, runner)
    runner.files[LAST_GOOD], runner.files[SECRETS + "/devices.json"] = last_good_fixture()
    runner.responses[(config.proxy.binary, "check", "-c", LIVE + ".watchdog.tmp")] = (
        CompletedResult(1))
    original = runner.files[LIVE]
    assert run_at(config, runner) == 2
    assert runner.files[LIVE] == original
    assert RESTART not in commands(runner)
    written = next(c[2] for c in runner.calls
                   if c[:2] == ("write_file", LIVE + ".watchdog.tmp"))
    assert "吊销凭据" not in written and "吊销设备" not in written
    assert ("replace", LIVE + ".watchdog.tmp", LIVE) not in runner.calls


@pytest.mark.parametrize("package", ["proxy", "rescue"])
def test_prune_rules_and_unchanged_text(package):
    from importlib import import_module

    prune = import_module(f"exitnode.{package}.lastgood").prune_revoked
    # 两个独立包采用相同的字符串接口，救援边界自行转换字节。
    text, devices = last_good_fixture()
    for unchanged in ("非 JSON 占位", "[]", "{}", '{"inbounds":[{}]}',
                      '{"inbounds":[{"users":[]}]}'):
        result, count = prune(unchanged, devices)
        assert result is unchanged and count == 0
    active = '[{"device_id":"保留设备","uuid":"保留凭据","revoked_at":null}]'
    original = '{ "inbounds": [ {"users": [{"uuid":"保留凭据"}]} ] }'
    assert prune(original, active)[0] is original
    result, count = prune(text, devices)
    assert count == 2
    assert json.loads(result)["inbounds"] == [
        {"users": [{"uuid": "保留凭据"}]},
        {"users": [{"name": "保留设备", "password": "测试密码"}]},
    ]
    assert result.endswith("\n")
    mixed = json.dumps({"inbounds": [{"users": [
        {"uuid": "吊销凭据", "name": "保留设备"},
        {"uuid": "保留凭据", "name": "吊销设备"},
        {"name": "保留设备"}, {"name": "未知设备"},
    ]}]})
    result, count = prune(mixed, devices)
    assert count == 2
    assert json.loads(result)["inbounds"][0]["users"] == [
        {"uuid": "保留凭据", "name": "吊销设备"}, {"name": "保留设备"}]
    result, count = prune(text, None)
    assert count == 4
    assert all(not inbound["users"] for inbound in json.loads(result)["inbounds"])


@pytest.mark.parametrize("package", ["proxy", "rescue"])
@pytest.mark.parametrize("devices", ["损坏", "{}", "[{}]", "[null]",
    '[{"device_id":"设备","revoked_at":null}]',
    '[{"uuid":"凭据","revoked_at":null}]',
    '[{"device_id":"设备","uuid":"凭据"}]',
    '[{"device_id":"设备","uuid":"凭据","revoked_at":false}]'])
def test_prune_corrupt_registry_is_always_rejected(package, devices):
    from importlib import import_module

    prune = import_module(f"exitnode.{package}.lastgood").prune_revoked
    with pytest.raises(ValueError, match="^设备登记表损坏，无法核对上次可用配置$"):
        prune("非 JSON 占位", devices)


RESET = ("systemctl", "reset-failed", "exitnode-proxy.service")


def clock_actions(config, runner):
    return [a for a in state.read(config, runner)["actions"] if a["action"] == "clock_adjusted"]


def test_reset_failed_precedes_restart_and_its_failure_is_harmless():
    config, runner = setup()
    broken(runner)
    for minute in range(3):
        run_at(config, runner, minute)
    assert run_at(config, runner, 3) == 1
    seen = commands(runner)
    assert seen[seen.index(RESTART) - 1] == RESET
    config, runner = setup()
    broken(runner)
    runner.responses[RESET] = CompletedResult(1, err="password=HIDDEN-SECRET")
    for minute in range(4):
        run_at(config, runner, minute)
    assert commands(runner).count(RESTART) == 1
    saved = state.read(config, runner)
    assert saved["actions"][-1]["action"] == "restart_service"
    assert saved["state"] == "degraded"
    assert "HIDDEN-SECRET" not in runner.files[state.path(config)]


def test_reset_failed_precedes_rollback_restart():
    config, runner = setup()
    broken(runner)
    exhausted(config, runner)
    runner.files[LAST_GOOD] = "LAST-GOOD-CONTENT"
    assert run_at(config, runner) == 1
    seen = commands(runner)
    assert seen[seen.index(RESTART) - 1] == RESET


def test_future_restart_times_are_dropped_and_restart_runs():
    config, runner = setup()
    broken(runner)
    value = exhausted(config, runner)
    value["restart_times"] = [(NOW + timedelta(hours=1)).isoformat()] * 3
    state.save(config, runner, value, NOW)
    assert run_at(config, runner) == 1
    assert commands(runner).count(RESTART) == 1
    saved = state.read(config, runner)
    assert all(at == NOW.isoformat() for at in saved["restart_times"])
    assert len(clock_actions(config, runner)) == 1
    reason = clock_actions(config, runner)[0]["reason"]
    assert "SECRET" not in reason and "test-identity" not in reason


def test_future_last_rollback_does_not_lock_rollback():
    config, runner = setup()
    broken(runner)
    value = exhausted(config, runner)
    value["last_rollback_at"] = (NOW + timedelta(days=1)).isoformat()
    state.save(config, runner, value, NOW)
    runner.files[LAST_GOOD] = "LAST-GOOD-CONTENT"
    assert run_at(config, runner) == 1
    assert runner.files[LIVE] == "LAST-GOOD-CONTENT"
    assert RESTART in commands(runner)
    assert state.read(config, runner)["last_rollback_at"] == NOW.isoformat()
    assert len(clock_actions(config, runner)) == 1


def test_future_reboot_and_first_failure_handling():
    config, runner = setup()
    broken(runner)
    value = state.fresh()
    value.update(state="manual", consecutive_failures=20,
                 first_failure_at=(NOW - timedelta(minutes=40)).isoformat(),
                 last_reboot_at=(NOW + timedelta(days=1)).isoformat())
    state.save(config, runner, value, NOW)
    assert run_at(config, runner) == 2
    assert commands(runner).count(REBOOT) == 1
    config, runner = setup()
    broken(runner)
    value = state.fresh()
    value.update(state="manual", consecutive_failures=20,
                 first_failure_at=(NOW + timedelta(days=1)).isoformat())
    state.save(config, runner, value, NOW)
    assert run_at(config, runner) == 2
    assert REBOOT not in commands(runner)
    assert state.read(config, runner)["first_failure_at"] == NOW.isoformat()
    assert len(clock_actions(config, runner)) == 1
    assert run_at(config, runner, 29) == 2
    assert REBOOT not in commands(runner)
    assert run_at(config, runner, 30) == 2
    assert commands(runner).count(REBOOT) == 1


def test_clock_tolerance_is_300_seconds():
    from exitnode.watchdog.ladder import sanitize_clock
    value = state.fresh()
    value["last_ok_at"] = (NOW + timedelta(seconds=299)).isoformat()
    assert sanitize_clock(value, NOW) == 0
    assert value["last_ok_at"] is not None
    value["last_ok_at"] = (NOW + timedelta(seconds=301)).isoformat()
    assert sanitize_clock(value, NOW) == 1
    assert value["last_ok_at"] is None
    assert value["actions"][-1]["action"] == "clock_adjusted"


def test_sanitize_clock_without_future_is_silent():
    from exitnode.watchdog.ladder import sanitize_clock
    value = state.fresh()
    value.update(last_ok_at=NOW.isoformat(), restart_times=[NOW.isoformat()],
                 restart_count_window=1)
    assert sanitize_clock(value, NOW) == 0
    assert value["actions"] == []
    config, runner = setup()
    assert run_at(config, runner) == 0
    assert not any(a["action"] == "clock_adjusted" for a in state.read(config, runner)["actions"])


def test_sanitize_clock_keeps_cooldown_within_backoff():
    from exitnode.watchdog.ladder import sanitize_clock

    value = state.fresh()
    deadline = (NOW + timedelta(seconds=600)).isoformat()
    value["next_action_at"] = deadline
    assert sanitize_clock(value, NOW, 900) == 0
    assert value["next_action_at"] == deadline
    assert value["actions"] == []
    assert sanitize_clock(value, NOW) == 1
    assert value["next_action_at"] is None
    assert value["actions"][-1]["action"] == "clock_adjusted"


def test_cooldown_beyond_backoff_is_still_future():
    from exitnode.watchdog.ladder import sanitize_clock

    value = state.fresh()
    deadline = (NOW + timedelta(seconds=1200)).isoformat()
    value["next_action_at"] = deadline
    assert sanitize_clock(value, NOW, 900) == 0
    assert value["next_action_at"] == deadline
    assert value["actions"] == []
    value["last_ok_at"] = (NOW + timedelta(seconds=301)).isoformat()
    assert sanitize_clock(value, NOW, 900) == 1
    assert value["last_ok_at"] is None
    assert value["next_action_at"] == deadline
    assert value["actions"][-1]["action"] == "clock_adjusted"
    value["next_action_at"] = (NOW + timedelta(seconds=1201)).isoformat()
    assert sanitize_clock(value, NOW, 900) == 1
    assert value["next_action_at"] is None
    assert value["actions"][-1]["action"] == "clock_adjusted"


def test_long_backoff_cooldown_is_respected_by_tick():
    runner = fake(pairing=True)
    original = runner.files[CONFIG]
    retry_changed = original.replace("retry_interval_seconds = 60", "retry_interval_seconds = 240")
    assert retry_changed != original
    runner.files[CONFIG] = retry_changed.replace("max_backoff_seconds = 300",
                                                "max_backoff_seconds = 900")
    assert runner.files[CONFIG] != retry_changed
    config = load(CONFIG, runner)
    runner.responses[("systemctl", "is-active", "exitnode-proxy.service")] = CompletedResult(out="active\n")
    runner.responses[("ss", "-ltnH")] = CompletedResult(out="LISTEN 0 128 *:443 *:*\n")
    runner.responses[("ss", "-lunH")] = CompletedResult(out="UNCONN 0 0 [::]:24443 [::]:*\n")
    runner.files[LIVE] = '{"password":"SECRET-PASSWORD","uuid":"test-identity"}'
    broken(runner)
    value = state.fresh()
    deadline = (NOW + timedelta(seconds=420)).isoformat()
    value.update(state="degraded", consecutive_failures=9,
                 first_failure_at=(NOW - timedelta(minutes=10)).isoformat(),
                 restart_times=[(NOW - timedelta(minutes=8)).isoformat(),
                                (NOW - timedelta(minutes=4)).isoformat()],
                 restart_count_window=2, next_action_at=deadline)
    state.save(config, runner, value, NOW)
    assert run_at(config, runner) == 1
    assert RESTART not in commands(runner)
    assert clock_actions(config, runner) == []
    saved = state.read(config, runner)
    assert saved["next_action_at"] == deadline
    assert saved["actions"][-1]["action"] == "wait"
    assert "冷却中" in saved["actions"][-1]["reason"]
    assert run_at(config, runner, 6) == 1
    assert RESTART not in commands(runner)
    assert run_at(config, runner, 7) == 1
    assert commands(runner).count(RESTART) == 1
    assert clock_actions(config, runner) == []


def test_default_backoff_keeps_cooldown_tolerance_at_600():
    for seconds in (600, 601):
        config, runner = setup()
        broken(runner)
        value = state.fresh()
        deadline = (NOW + timedelta(seconds=seconds)).isoformat()
        value.update(state="degraded", consecutive_failures=9,
                     first_failure_at=(NOW - timedelta(minutes=10)).isoformat(),
                     restart_times=[(NOW - timedelta(minutes=8)).isoformat(),
                                    (NOW - timedelta(minutes=4)).isoformat()],
                     restart_count_window=2, next_action_at=deadline)
        state.save(config, runner, value, NOW)
        assert run_at(config, runner) == 1
        if seconds == 600:
            assert clock_actions(config, runner) == []
            assert RESTART not in commands(runner)
            saved = state.read(config, runner)
            assert saved["next_action_at"] == deadline
            assert saved["actions"][-1]["action"] == "wait"
        else:
            assert len(clock_actions(config, runner)) == 1
            assert commands(runner).count(RESTART) == 1


def test_decide_respects_cooldown_within_backoff_without_sanitize():
    runner = fake(pairing=True)
    original = runner.files[CONFIG]
    retry_changed = original.replace("retry_interval_seconds = 60", "retry_interval_seconds = 240")
    assert retry_changed != original
    runner.files[CONFIG] = retry_changed.replace("max_backoff_seconds = 300",
                                                "max_backoff_seconds = 900")
    assert runner.files[CONFIG] != retry_changed
    config = load(CONFIG, runner)
    value = state.fresh()
    value.update(state="degraded", consecutive_failures=9,
                 first_failure_at=(NOW - timedelta(minutes=10)).isoformat(),
                 restart_times=[(NOW - timedelta(minutes=8)).isoformat(),
                                (NOW - timedelta(minutes=4)).isoformat()],
                 restart_count_window=2,
                 next_action_at=(NOW + timedelta(seconds=420)).isoformat())
    rows = [{"layer": "L-proxy", "result": "失败", "reason": "测试"}]
    action = decide(value, rows, NOW, config)
    assert action.name == "wait"
    assert "冷却中" in action.reason
    value["next_action_at"] = (NOW + timedelta(seconds=1201)).isoformat()
    assert decide(value, rows, NOW, config).name == "restart_service"


PRESSURE_MEMORY = "/proc/pressure/memory"
PRESSURE_CPU = "/proc/pressure/cpu"
CHECK_TIMEOUT = RunnerError("系统命令无法执行或执行超时")


def pressure(runner, *, memory_some=0.0, memory_full=0.0, cpu_some=0.0):
    runner.files[PRESSURE_MEMORY] = (
        f"some avg10={memory_some:.2f} avg60=1.25 avg300=0.45 total=123456\n"
        f"full avg10={memory_full:.2f} avg60=0.75 avg300=0.29 total=65432\n")
    runner.files[PRESSURE_CPU] = (
        f"some avg10={cpu_some:.2f} avg60=13.50 avg300=8.20 total=987654\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")


def proxy_row(config, runner):
    return next(p for p in state.read(config, runner)["probes"] if p["layer"] == "L-proxy")


def test_pressure_reading_is_written_into_the_record():
    config, runner = setup()
    pressure(runner, memory_some=3.5, memory_full=1.25, cpu_some=38.5)
    assert run_at(config, runner) == 0
    assert state.read(config, runner)["pressure"] == {
        "memory_some_avg10": 3.5, "memory_some_avg60": 1.25,
        "memory_full_avg10": 1.25, "memory_full_avg60": 0.75,
        "cpu_some_avg10": 38.5, "cpu_some_avg60": 13.5}


@pytest.mark.parametrize("memory,cpu", [
    (None, None), ("乱码", "乱码"), ("some avg10=abc avg60=1 avg300=1 total=1\n", ""),
])
def test_unreadable_pressure_is_recorded_as_unknown(memory, cpu):
    config, runner = setup()
    if memory is not None:
        runner.files[PRESSURE_MEMORY], runner.files[PRESSURE_CPU] = memory, cpu
    assert run_at(config, runner) == 0
    assert state.read(config, runner)["pressure"] is None


@pytest.mark.parametrize("reading,expected", [
    (None, False),
    ({"memory_some_avg10": 19.99, "memory_full_avg10": 9.99, "cpu_some_avg10": 59.99}, False),
    ({"memory_some_avg10": 20.0, "memory_full_avg10": 0.0, "cpu_some_avg10": 0.0}, True),
    ({"memory_some_avg10": 0.0, "memory_full_avg10": 10.0, "cpu_some_avg10": 0.0}, True),
    ({"memory_some_avg10": 0.0, "memory_full_avg10": 0.0, "cpu_some_avg10": 60.0}, True),
])
def test_starved_thresholds(reading, expected):
    assert probes.starved(reading) is expected


@pytest.mark.parametrize("stalled", ["is-active", "check"])
def test_stalled_probe_on_starved_machine_is_unknown_and_never_escalates(stalled):
    config, runner = setup()
    pressure(runner, memory_some=65.0, memory_full=35.0, cpu_some=20.0)
    key = (("systemctl", "is-active", "exitnode-proxy.service") if stalled == "is-active"
           else (config.proxy.binary, "check", "-c", LIVE))
    runner.responses[key] = CHECK_TIMEOUT
    for minute in range(45):
        assert run_at(config, runner, minute) == 0
    row = proxy_row(config, runner)
    assert row["result"] == "未知"
    assert row["reason"] == "整机内存或处理器吃紧，检查命令没跑完，暂不据此判故障"
    value = state.read(config, runner)
    assert value["state"] == "normal" and value["consecutive_failures"] == 0
    assert value["actions"] == []
    sent = commands(runner)
    assert RESTART not in sent and REBOOT not in sent
    # 没有明确通过，就不把当前配置记成「上次可用」。
    assert LAST_GOOD not in runner.files


def test_stalled_probe_on_idle_machine_still_counts_as_failure():
    config, runner = setup()
    pressure(runner, memory_some=0.4, memory_full=0.2, cpu_some=8.0)
    runner.responses[(config.proxy.binary, "check", "-c", LIVE)] = CHECK_TIMEOUT
    for minute in range(3):
        assert run_at(config, runner, minute) == 1
    assert proxy_row(config, runner)["result"] == "失败"
    assert run_at(config, runner, 3) == 1
    assert commands(runner).count(RESTART) == 1


def test_stalled_probe_without_pressure_files_still_counts_as_failure():
    config, runner = setup()
    runner.responses[(config.proxy.binary, "check", "-c", LIVE)] = CHECK_TIMEOUT
    assert run_at(config, runner) == 1
    assert proxy_row(config, runner)["result"] == "失败"


@pytest.mark.parametrize("fault", ["inactive", "bad-config"])
def test_definite_tunnel_fault_on_starved_machine_still_recovers(fault):
    config, runner = setup()
    pressure(runner, memory_some=65.0, memory_full=35.0, cpu_some=90.0)
    if fault == "inactive":
        broken(runner)
    else:
        runner.responses[(config.proxy.binary, "check", "-c", LIVE)] = CompletedResult(1)
    for minute in range(4):
        assert run_at(config, runner, minute) == 1
    assert proxy_row(config, runner)["result"] == "失败"
    assert commands(runner).count(RESTART) == 1


def test_record_written_before_this_version_still_loads():
    config, runner = setup()
    value = state.fresh()
    value.update(restart_times=[NOW.isoformat()], restart_count_window=1)
    state.save(config, runner, value, NOW)
    old = json.loads(runner.files[state.path(config)])
    del old["pressure"]
    runner.files[state.path(config)] = json.dumps(old, ensure_ascii=False)
    loaded = state.read(config, runner)
    assert loaded["pressure"] is None and loaded["restart_count_window"] == 1
    pressure(runner, cpu_some=12.0)
    assert run_at(config, runner) == 0
    saved = state.read(config, runner)
    assert not any(a["action"] == "rebuild_state" for a in saved["actions"])
    assert saved["pressure"]["cpu_some_avg10"] == 12.0


@pytest.mark.parametrize("junk", ["很高", 3, ["a"], {"memory_some_avg10": "高"}])
def test_junk_pressure_in_record_is_dropped_not_treated_as_corrupt(junk):
    config, runner = setup()
    state.save(config, runner, state.fresh(), NOW)
    raw = json.loads(runner.files[state.path(config)])
    raw["pressure"] = junk
    runner.files[state.path(config)] = json.dumps(raw, ensure_ascii=False)
    assert state.read(config, runner)["pressure"] is None
