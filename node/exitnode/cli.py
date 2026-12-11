"""面向维护人员的七个命令，所有主机副作用通过 Runner。"""

import argparse
import contextlib
import getpass
import io
import ipaddress
import json
import subprocess
import sys
import unicodedata
import zipfile
from pathlib import PurePosixPath

from . import (
    __version__,
    authdeploy,
    authsync,
    device,
    nft,
    publisher,
    report,
    resguard,
    service,
    systemd,
    tcptune,
)
from .admin import publish as winclient_publish
from .admin import server as admin_server
from .config import ConfigError, load
from .log import redact
from .manifest import UNITS, Manifest
from .proxy.kernel import require_kernel
from .rescue import probes as rescue_probes
from .rescue import state as rescue_state
from .rescue.runner import RealRunner as RescueRealRunner
from .runner import RealRunner, RunnerError
from .status import State, evaluate
from .watchdog import state as watchdog_state
from .watchdog import tick as watchdog_tick

JOURNAL_UNITS = ("exitnode-proxy.service", "exitnode-admin.service", "exitnode-nft.service",
                 "exitnode-watchdog.service", "exitnode-rescue.service",
                 "exitnode-recover.service", "exitnode-authsync.service",
                 "exitnode-publisher.service", "exitnode-console.service",
                 "exitnode-console-status.service", "exitnode-authserver.service")


class ChineseParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, add_help=False, **kwargs)
        self.add_argument("-h", "--help", action="help", help="显示帮助并退出")
        self._positionals.title = "命令"
        self._optionals.title = "选项"

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "参数错误：请查看帮助，检查命令名称、必填参数及参数取值。\n")

    def format_usage(self):
        return super().format_usage().replace("usage:", "用法：")

    def format_help(self):
        return super().format_help().replace("usage:", "用法：")


def parser():
    root = ChineseParser(prog="exitnode", description="出口节点安装、检查与撤回工具")
    root.add_argument("--config", default="/etc/exitnode/config.toml", help="配置文件路径")
    root.add_argument("--placeholder", choices=["admin", "proxy"], help=argparse.SUPPRESS)
    sub = root.add_subparsers(dest="command", title="可用命令")
    descriptions = {"init": "安装基础组件", "check": "按层检查网络", "status": "查看运行状态",
                    "diagnose": "导出脱敏诊断包", "upgrade": "检查并安全更新程序",
                    "rollback": "撤回安装步骤", "uninstall": "卸载本项目组件"}
    for name, description in descriptions.items():
        command = sub.add_parser(name, help=description, description=description)
        command.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
        if name in {"check", "status"}:
            command.add_argument("--json", action="store_true", help="输出机器可读结果")
        if name == "diagnose":
            command.add_argument("--output", required=True, help="诊断压缩包保存路径")
        if name == "upgrade":
            command.add_argument("--version", help=argparse.SUPPRESS)
            command.add_argument("--file", help="本地升级包路径")
            command.add_argument("--signature", help="签名路径，默认升级包路径加 .sig")
            command.add_argument("--check", action="store_true", help="只检查升级包，不安装")
            command.add_argument("--allow-downgrade", action="store_true",
                                 help="允许安装比当前版本或已安装过的最高版本更低的版本")
            command.add_argument("--switch", metavar="版本",
                                 help="切换到已安装且未标记失败的版本，不下载升级包")
            command.add_argument("--recover", action="store_true",
                                 help="只收尾上次未完成的更新，不检查网络、不下载")
        if name == "rollback":
            command.add_argument("--to-step", help="保留该步骤及之前的步骤")
        if name == "uninstall":
            command.add_argument("--purge", action="store_true", help="同时永久删除凭据目录")
    authserver = sub.add_parser("authserver", help="装、查看或撤回本机的邀请码鉴权服务")
    authserver.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = authserver.add_subparsers(dest="authserver_action", required=True)
    for name in ("install", "status", "remove"):
        action = actions.add_parser(name)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
        if name == "install":
            action.add_argument("--port", type=int, default=None)
            action.add_argument("--host", default=None)
            action.add_argument("--replace", action="store_true")
        elif name == "status":
            action.add_argument("--json", action="store_true")
        else:
            action.add_argument("--purge", action="store_true")
    devices = sub.add_parser("device", help="管理自用设备与配对文件", description="管理自用设备与配对文件")
    devices.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = devices.add_subparsers(dest="device_action", title="设备操作", required=True)
    for name, description in {"add": "添加设备并导出配对文件", "list": "列出设备（不含凭据）",
                              "revoke": "停用设备", "export": "重新导出配对文件"}.items():
        action = actions.add_parser(name, help=description, description=description)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
        if name == "list":
            action.add_argument("--json", action="store_true", help="输出机器可读结果")
        else:
            action.add_argument("--name", required=True, help="设备名字")
        if name in {"add", "export"}:
            action.add_argument("--host", help="节点公网 IPv4 地址；不填则自动获取")
        if name == "add":
            action.add_argument("--platform", choices=["windows", "android"], default="windows",
                                help="设备平台（默认 windows）")
    watcher = sub.add_parser("watchdog", help="运行或查看看门狗", description="运行或查看看门狗")
    watcher.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = watcher.add_subparsers(dest="watchdog_action", required=True, title="看门狗操作")
    for name, description in (("tick", "执行一轮检查与恢复"), ("status", "读取最近检查记录")):
        action = actions.add_parser(name, help=description, description=description)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    sync_parser = sub.add_parser("authsync", help="运行或查看名单同步")
    sync_parser.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = sync_parser.add_subparsers(dest="authsync_action", required=True, title="名单同步操作")
    for name, description in (("tick", "执行一轮名单同步"), ("status", "查看名单同步记录")):
        action = actions.add_parser(name, help=description, description=description)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    publish_parser = sub.add_parser("publisher", help="管理入口端口映射")
    publish_parser.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = publish_parser.add_subparsers(dest="publisher_action", required=True, title="入口映射操作")
    for name, description in (("tick", "申请端口映射"), ("status", "查看映射记录"),
                              ("remove", "删除端口映射")):
        action = actions.add_parser(name, help=description, description=description)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    rescue = sub.add_parser("rescue", help="查看或维护独立救援程序")
    rescue.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = rescue.add_subparsers(dest="rescue_action", required=True, title="救援操作")
    for name, description in (("status", "查看最近救援记录"), ("refresh", "手动更新救援程序")):
        action = actions.add_parser(name, help=description)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    packages = sub.add_parser("winclient", help="托管 Windows 客户端包")
    packages.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = packages.add_subparsers(dest="winclient_action", required=True)
    upload = actions.add_parser("publish", help="发布客户端包")
    upload.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    for name in ("exe", "manifest", "signature"):
        upload.add_argument("--" + name, required=True, help="待发布文件路径")
    upload.add_argument("--allow-downgrade", action="store_true", help="允许发布旧版本")
    status = actions.add_parser("status", help="查看已托管版本")
    status.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    admin = sub.add_parser("admin", help="客户端包托管服务")
    admin.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = admin.add_subparsers(dest="admin_action", required=True)
    foreground = actions.add_parser("serve", help="前台运行只读托管服务")
    foreground.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    console = sub.add_parser("console", help="节点管理网页")
    console.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    actions = console.add_subparsers(dest="console_action", required=True, title="管理网页操作")
    for name, description in (("serve", "前台运行管理网页"), ("snapshot", "写一份检查记录"),
                              ("password", "生成并设置新的管理密码"),
                              ("admin-key", "设置鉴权服务的管理密钥")):
        action = actions.add_parser(name, help=description, description=description)
        action.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径")
    return root


def refresh(source_dir, target_dir, rescue_runner=None):
    """显式更新独立副本；主程序 Runner 不参与目录交换。"""
    runner = rescue_runner if rescue_runner is not None else RescueRealRunner()
    expected = rescue_probes.hashes(runner, source_dir)
    if not {"__init__.py", "__main__.py", "runner.py", "state.py", "probes.py", "actions.py"} <= expected.keys():
        raise ValueError("救援源码不完整，未更新")
    staging = target_dir + ".staging"
    runner.remove_tree(staging)
    runner.copy_tree(source_dir, staging)
    if rescue_probes.hashes(runner, staging) != expected:
        raise ValueError("救援副本校验失败，未更新")
    # 暂存目录尚未改名，用显式包搜索路径导入，不能误查已安装的旧副本。
    code = ("import importlib.util,sys; "
            "p=sys.argv[1]; "
            "s=importlib.util.spec_from_file_location('exitnode_rescue',p+'/__init__.py',"
            "submodule_search_locations=[p]); "
            "m=importlib.util.module_from_spec(s); sys.modules['exitnode_rescue']=m; "
            "s.loader.exec_module(m); import exitnode_rescue.__main__")
    try:
        import_result = runner.run(["python3", "-P", "-c", code, staging], timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("救援副本导入失败或超时，未更新") from None
    if import_result.code:
        raise ValueError("救援副本不能导入，未更新")
    if rescue_probes.hashes(runner, staging) != expected:
        raise ValueError("救援副本导入后内容变化，未更新")
    try:
        runner.replace(staging, target_dir)
    except OSError:
        value = rescue_state.read(runner)
        value.update(state="manual", reason="救援代码替换失败，请人工检查残留目录")
        try:
            rescue_state.save(runner, value)
            rescue_state.history(runner, "refresh", "failed")
        except OSError:
            pass  # 磁盘不可写时不能保证记录成功，仍将原异常交给调用方。
        raise


def _install(config, config_path, runner, manifest):
    successful = []

    def apply(step, action, undo):
        changed = manifest.apply(step, action, undo)
        successful.append(step + ("：已完成" if changed else "：已完成，跳过"))
        return changed

    try:
        from .updater import layout

        layout.repair(config, runner)
        program_path = layout.root(config) + "/current"
        # 修好 current 链接后再核对内核存在和版本，拒绝时不得写入任何服务单元。
        kernel_path = next((path for path in (program_path + "/bin/sing-box",
                           config.proxy.binary, "/usr/bin/sing-box", "/usr/local/bin/sing-box")
                            if runner.exists(path)), None)
        if kernel_path is None:
            raise ValueError("未找到 sing-box，请先安装 sing-box 内核；不会自动下载")
        require_kernel(service.ProxyRunner(runner), kernel_path)
        # 托管服务以动态账户运行、没有任何能力，只能监听高端口并只收本机连接。
        if config.admin.port < 1024:
            raise ValueError("托管服务已降权运行，admin.port 须不小于 1024")
        if not ipaddress.ip_address(config.admin.bind).is_loopback:
            raise ValueError("托管服务只允许监听回环地址(IPAddressAllow=localhost 只放本机连接)")
        for name, directory in (("数据目录", config.node.data_dir),
                                ("凭据目录", config.node.secrets_dir)):
            # 数据与凭据在撤回时保留，卸载只清除清单管理的产物。
            apply(name, lambda p=directory: runner.mkdir(p),
                  {"kind": "remove_file", "path": directory, "preserve": True})

        def create_account():
            if runner.run(["getent", "passwd", service.SERVICE_USER], check=False).code:
                runner.run(["useradd", "--system", "--no-create-home",
                            "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
                            "--user-group", service.SERVICE_USER])

        apply("创建服务账户", create_account, {"kind": "user", "name": service.SERVICE_USER})
        # 配置文件按设计不含凭据(凭据只在 secrets 目录)，托管服务以动态账户读取它。
        apply("配置文件权限", lambda: runner.chmod(config_path, 0o644),
              {"kind": "remove_file", "path": config_path, "preserve": True})
        if not apply("安装程序目录", lambda: layout.bootstrap(config, runner),
                     {"kind": "remove_file", "path": layout.releases(config), "preserve": True}):
            layout.bootstrap(config, runner)
        rescue_units = {"exitnode-rescue.service", "exitnode-rescue.timer"}
        recover_unit = "exitnode-recover.service"
        # 收尾单元排在隧道服务单元之后单独写入。
        for unit in sorted(UNITS - {service.UNIT, recover_unit} - rescue_units):
            path = "/etc/systemd/system/" + unit
            text = systemd.render(unit, {"config_path": config_path, "program_path": program_path})
            step = "写入" + unit

            def write_unit(p=path, content=text, step_id=step):
                if runner.exists(p) and runner.read_file(p) != content:
                    raise ValueError("已有服务文件与安装内容不同，请先由维护人员确认")
                runner.write_file(p, content, 0o644)

            # 初次碰到已有文件时拒绝认领，避免撤回删除别人管理的文件。
            if runner.exists(path) and not any(s["step"] == step for s in manifest.steps):
                raise ValueError("已有同名服务文件未在本安装清单中，请联系维护人员")
            apply(step, write_unit, {"kind": "systemctl", "unit": unit})
        guard_known = any(s["step"] == resguard.STEP for s in manifest.steps)
        if config.node.resource_guard:
            # 与已有服务文件一样拒绝认领：撤回时不许删别人的文件。
            if not guard_known and resguard.present(runner):
                raise ValueError("已有同名资源设置文件未在本安装清单中，请联系维护人员")
            running = any(s["step"] == "启用隧道服务" and s["done_at"] for s in manifest.steps)
            guard_changed = []

            def write_guard():
                guard_changed.append(resguard.install(runner))

            # 排在第一次启动服务之前，新装的节点不用为它重启；装过的节点每次 init
            # 按当前程序再比对一次，有改动才重启常驻服务。
            if not apply(resguard.STEP, write_guard,
                         {"kind": "resguard", "path": resguard.SLICE_PATH}):
                write_guard()
            if guard_changed[-1] and running:
                successful.append("资源保底：设置已生效，在跑的常驻服务重启了一次，隧道会断几秒后自动重连")
        elif guard_known and resguard.remove(runner):
            successful.append("资源保底：开关已关，已撤掉设置，在跑的常驻服务重启了一次")
        apply("重载服务定义", lambda: runner.run(["systemctl", "daemon-reload"]),
              {"kind": "systemctl", "unit": "exitnode-admin.service", "reload_only": True})
        apply("启用管理面",
              lambda: runner.run(["systemctl", "enable", "--now", "exitnode-admin.service"]),
              {"kind": "systemctl", "unit": "exitnode-admin.service"})
        if not any(s["step"] == "安装网络规则" for s in manifest.steps) and nft._exists(runner):
            raise ValueError("已有同名规则表未在本安装清单中，请联系维护人员")
        context = {"reality_port": config.proxy.reality_port, "hy2_port": config.proxy.hy2_port,
                   "admin_port": config.admin.port, "admin_bind": config.admin.bind,
                   "service_user": service.SERVICE_USER}
        apply("安装网络规则", lambda: nft.apply(runner, context), {"kind": "nft"})
        # 规则文件先删表再建表，重复加载不累加规则；当场启动，装完「服务加固」检查即可通过。
        apply("启用防火墙规则单元",
              lambda: runner.run(["systemctl", "enable", "--now", "exitnode-nft.service"]),
              {"kind": "systemctl", "unit": "exitnode-nft.service"})
        apply("检查 sing-box 二进制", lambda: None,
              {"kind": "remove_file", "path": config.proxy.binary, "preserve": True})
        service.ensure_credentials(config, runner)
        manifest.steps = Manifest(manifest.path, runner).steps
        successful.append("生成隧道凭据：已完成")
        service.publish(config, runner)
        manifest.steps = Manifest(manifest.path, runner).steps
        successful.append("渲染隧道配置：已完成")
        # 老节点再跑 init 时这一步把旧的 0600 修成新权限。
        apply("设置凭据文件权限", lambda: service.apply_permissions(runner),
              {"kind": "remove_file", "path": service.SECRETS, "preserve": True})
        path = "/etc/systemd/system/" + service.UNIT
        step = "写入" + service.UNIT
        if runner.exists(path) and not any(s["step"] == step for s in manifest.steps):
            raise ValueError("已有同名服务文件未在本安装清单中，请联系维护人员")
        text = systemd.render(service.UNIT,
                              {"config_path": config_path, "program_path": program_path},
                              binary=config.proxy.binary)

        def write_proxy():
            if runner.exists(path) and runner.read_file(path) != text:
                raise ValueError("已有服务文件与安装内容不同，请先由维护人员确认")
            runner.write_file(path, text, 0o644)

        apply(step, write_proxy, {"kind": "systemctl", "unit": service.UNIT})
        recover_path = "/etc/systemd/system/" + recover_unit
        recover_step = "写入exitnode-recover.service"
        if runner.exists(recover_path) and not any(s["step"] == recover_step
                                                   for s in manifest.steps):
            raise ValueError("已有同名服务文件未在本安装清单中，请联系维护人员")
        recover_text = systemd.render(recover_unit,
                                      {"config_path": config_path, "program_path": program_path})

        def write_recover():
            if runner.exists(recover_path) and runner.read_file(recover_path) != recover_text:
                raise ValueError("已有服务文件与安装内容不同，请先由维护人员确认")
            runner.write_file(recover_path, recover_text, 0o644)

        apply(recover_step, write_recover, {"kind": "systemctl", "unit": recover_unit})
        apply("重载隧道服务定义", lambda: runner.run(["systemctl", "daemon-reload"]),
              {"kind": "systemctl", "unit": service.UNIT, "reload_only": True})
        apply("启用隧道服务",
              lambda: runner.run(["systemctl", "enable", "--now", service.UNIT]),
              {"kind": "systemctl", "unit": service.UNIT})
        if config.node.tcp_bbr:
            bbr = next((s for s in manifest.steps if s["step"] == tcptune.STEP), None)
            # 与已有服务文件一样拒绝认领：撤回时不许删别人的文件。
            if bbr is None and runner.exists(tcptune.DROPIN):
                raise ValueError("已有同名系统设置文件未在本安装清单中，请联系维护人员")
            # 这一步已装过就直接跳过，不探测也不调命令。
            if (bbr is not None and bbr["done_at"]) or tcptune.available(runner):
                apply(tcptune.STEP, lambda: tcptune.apply(runner),
                      {"kind": "sysctl", "path": tcptune.DROPIN})
            else:
                successful.append("传输算法：内核没有 BBR，保持系统默认，跳过")
        # 只在开机时运行收尾，不加 --now。
        apply("启用更新收尾服务",
              lambda: runner.run(["systemctl", "enable", recover_unit]),
              {"kind": "systemctl", "unit": recover_unit})
        if config.watchdog.enabled:
            apply("启用看门狗定时器",
                  lambda: runner.run(["systemctl", "enable", "--now", "exitnode-watchdog.timer"]),
                  {"kind": "systemctl", "unit": "exitnode-watchdog.timer"})
        if config.authsync.enabled:
            if not runner.exists(authsync.KEY_PATH):
                raise ValueError("已启用名单同步,但未找到节点密钥文件,请把鉴权服务器的 node_key 写入 "
                                 "/var/lib/exitnode/secrets/authserver-node-key")
            apply("启用名单同步定时器",
                  lambda: runner.run(["systemctl", "enable", "--now", "exitnode-authsync.timer"]),
                  {"kind": "systemctl", "unit": "exitnode-authsync.timer"})
        if config.publisher.mode == "upnp":
            apply("启用入口端口映射定时器",
                  lambda: runner.run(["systemctl", "enable", "--now", "exitnode-publisher.timer"]),
                  {"kind": "systemctl", "unit": "exitnode-publisher.timer"})
            if not runner.exists(publisher.TOOL):
                successful.append("入口端口映射:未找到 upnpc,请执行 apt install miniupnpc,否则需在路由器上手动转发端口")
        if config.console.enabled:
            from .console import install as console_install

            # 放行目录被别人建过时拒绝认领，避免撤回删除别人的文件。
            if (runner.exists(console_install.DROPIN_DIR)
                    and not any(s["step"] == "管理网页放行目录" for s in manifest.steps)):
                raise ValueError("已有同名服务文件未在本安装清单中，请联系维护人员")
            apply("管理网页放行目录",
                  lambda: runner.mkdir(console_install.DROPIN_DIR, 0o755),
                  {"kind": "remove_file", "path": console_install.DROPIN_DIR})
            changed = []

            def write_console_allow():
                # 每次 init 都按当前配置再比对一次，鉴权服务搬走后不会留下旧地址。
                if console_install.sync_dropin(config, runner):
                    changed.append(True)

            if not apply("写入管理网页放行", write_console_allow,
                         {"kind": "remove_file", "path": console_install.DROPIN}):
                write_console_allow()
            if any(changed):
                runner.run(["systemctl", "daemon-reload"])
                runner.run(["systemctl", "try-restart", "exitnode-console.service"], check=False)
            password = []

            def prepare_console_credentials():
                value = console_install.prepare(config, runner)
                if value is not None:
                    password.append(value)

            # 凭据文件被删时下次 init 会补生成，所以这一步没做完也要再跑一次。
            if not apply("准备管理网页凭据", prepare_console_credentials,
                         {"kind": "remove_file",
                          "path": service.SECRETS + "/console-password",
                          "preserve": True}):
                prepare_console_credentials()
            if password:
                print("管理网页密码:" + password[0]
                      + "(只显示这一次;忘了可在节点上运行 exitnode console password 重新生成)")
                print("管理网页地址:" + "、".join(console_install.urls(config, runner)))
            apply("启用管理网页",
                  lambda: runner.run(["systemctl", "enable", "--now",
                                      "exitnode-console.service"]),
                  {"kind": "systemctl", "unit": "exitnode-console.service"})
            apply("启用管理网页检查定时器",
                  lambda: runner.run(["systemctl", "enable", "--now",
                                      "exitnode-console-status.timer"]),
                  {"kind": "systemctl", "unit": "exitnode-console-status.timer"})

        def install_rescue():
            current = layout.current_target(config, runner)
            if not layout.valid_release(runner, current):
                raise ValueError("当前程序校验失败，未安装救援包")
            source = current + "/exitnode/rescue"
            if not runner.exists(source + "/__main__.py"):
                raise ValueError("救援源码不完整")
            runner.mkdir(rescue_probes.RESCUE, 0o755)
            code = rescue_probes.RESCUE + "/exitnode_rescue"
            if not runner.exists(code):
                runner.copy_tree(source, code)
            elif layout.hashes(runner, source) != layout.hashes(runner, code):
                # 独立救援代码只由 rescue refresh 更新，安装不替维护人员换。
                raise ValueError("独立救援代码与当前程序自带的不一致，请先运行 exitnode rescue refresh，再重跑安装")
            factory = rescue_probes.FACTORY
            if not runner.exists(factory):
                runner.copy_tree(current, factory)
            elif not layout.valid_release(runner, factory):
                # 上次复制到一半就停了，或文件坏了：救援用不了这一份，按当前程序重建。
                runner.remove_tree(factory)
                runner.copy_tree(current, factory)
                successful.append("出厂包不完整，已按当前程序重建")
            # 出厂包完整时不管版本和当前程序是否相同都不动：换成新版本是救援「提升」的事。
            for unit in sorted(rescue_units):
                path = "/etc/systemd/system/" + unit
                text = systemd.render(unit, {"config_path": config_path, "program_path": program_path})

                def write_rescue_unit(p=path, content=text):
                    if runner.exists(p):
                        if runner.read_file(p) != content:
                            raise ValueError("已有救援服务文件内容不同，请维护人员确认")
                        return
                    runner.write_file(p, content, 0o644)

                apply("写入" + unit, write_rescue_unit, {"kind": "systemctl", "unit": unit})
            runner.run(["systemctl", "daemon-reload"])

        apply("安装救援单元", install_rescue,
              {"kind": "remove_file", "path": rescue_probes.RESCUE, "preserve": True})
        apply("启用救援定时器",
              lambda: runner.run(["systemctl", "enable", "--now", "exitnode-rescue.timer"]),
              {"kind": "systemctl", "unit": "exitnode-rescue.timer"})
        if config.watchdog.hardware:
            if runner.exists("/dev/watchdog"):
                hardware_path = "/etc/systemd/system.conf.d/exitnode-watchdog.conf"
                if (runner.exists(hardware_path)
                        and not any(s["step"] == "硬件看门狗" for s in manifest.steps)):
                    raise ValueError("已有硬件看门狗文件未在本安装清单中，请联系维护人员")

                def hardware():
                    runner.mkdir("/etc/systemd/system.conf.d", 0o755)
                    runner.write_file(hardware_path,
                                      "[Manager]\nRuntimeWatchdogSec=60\nRebootWatchdogSec=10min\n",
                                      0o644)
                    runner.run(["systemctl", "daemon-reexec"])

                apply("硬件看门狗", hardware,
                      {"kind": "remove_file", "path": hardware_path, "daemon_reexec": True})
            else:
                successful.append("硬件看门狗：设备不存在，跳过")
        if not device.registry(config, runner).all():
            device.add(config, runner, name="第一台电脑")
            print("请把这个文件拷到 U 盘带去电脑")
    except (OSError, RuntimeError, ValueError) as exc:
        print("成功项：" + ("；".join(successful) or "无"))
        print("失败项：" + redact(str(exc)))
        print("下一步：排除问题后重新安装以续跑，或使用撤回命令。")
        return 1
    print("成功项：" + "；".join(successful))
    print("失败项：无。隧道配置已校验，服务已启用；请用 check 检查当前运行状态。"
          "请导入配对文件后检查外网实际连接。")
    return 0


def _diagnose(runner, config, result, output):
    log_path = config.node.data_dir.rstrip("/") + "/logs/exitnode.log"
    tail = "暂无日志"
    if runner.exists(log_path):
        tail = "\n".join(runner.read_file(log_path).splitlines()[-100:])
    argv = ["journalctl", "--no-pager", "-o", "short-iso", "-n", "300"]
    for unit in JOURNAL_UNITS:
        argv.extend(["-u", unit])
    try:
        journal = runner.run(argv, check=False, timeout=20)
    except (OSError, RuntimeError):
        system_log = "无法读取系统日志"
    else:
        system_log = ("无法读取系统日志" if journal.code
                      else journal.out.strip() or "暂无系统日志")
    payload = {"version": __version__, "check": result, "config": config.sanitized()}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("诊断.json", redact(json.dumps(payload, ensure_ascii=False, indent=2)))
        archive.writestr("最近日志.txt",
                         redact("【程序日志】\n" + tail + "\n\n【系统日志】\n" + system_log))
    runner.write_bytes(output, stream.getvalue(), 0o600)
    print("诊断包已保存，凭据已打码；分享前请再次检查其中的网络和设备信息。")


def _write_secret(runner, name, value):
    path = service.SECRETS + "/" + name
    temporary = path + ".tmp"
    try:
        runner.write_file(temporary, value + "\n", 0o600)
        runner.replace(temporary, path)
    finally:
        if runner.exists(temporary):
            runner.write_file(temporary, "", 0o600)
            runner.remove(temporary)


def _restart_console(runner):
    with contextlib.suppress(RunnerError):
        runner.run(["systemctl", "try-restart", "exitnode-console.service"], check=False)


def _console(args, config, runner):
    from .console import auth
    from .console import server as console_server
    from .console import snapshot as console_snapshot

    action = args.console_action
    if action == "serve":
        if not config.console.enabled:
            print("管理网页未启用(配置 console.enabled 为 false)", file=sys.stderr)
            return 2
        from .log import configure

        configure(runner, level=config.node.log_level)
        try:
            console_server.serve(config)
            return 0
        except OSError:
            print("管理网页启动失败,请检查监听配置。", file=sys.stderr)
            return 1
    if action == "snapshot":
        try:
            console_snapshot.write(config, runner, console_snapshot.collect(config, runner))
        except (OSError, RunnerError, ValueError):
            print("检查记录写入失败", file=sys.stderr)
            return 1
        return 0
    if action == "password":
        password = auth.generate_password()
        _write_secret(runner, "console-password", auth.hash_password(password))
        _restart_console(runner)
        print("管理网页新密码:" + password)
        print("只显示这一次;旧密码已失效,已登录的网页要重新登录。")
        return 0
    # 终端里用不回显的方式读密钥，避免密钥显示在屏幕和远控画面上。
    if sys.stdin.isatty():
        admin_key = getpass.getpass("请粘贴鉴权服务管理密钥后回车(输入不显示):")
    else:
        admin_key = sys.stdin.readline().rstrip("\r\n")
    admin_key = admin_key.strip()
    if (not admin_key or len(admin_key) > 512
            or any(unicodedata.category(c) == "Cc" for c in admin_key)):
        print("管理密钥无效:不能为空、不能超过 512 个字符、不能含控制字符", file=sys.stderr)
        return 1
    _write_secret(runner, "authserver-admin-key", admin_key)
    _restart_console(runner)
    print("鉴权服务管理密钥已保存。")
    return 0


def main(argv=None, runner=None, rescue_runner=None):
    args = parser().parse_args(argv)
    if args.placeholder == "proxy":
        print("服务尚未接入，此入口仅为安装占位。", file=sys.stderr)
        return 2
    if args.placeholder == "admin":
        args.command, args.admin_action = "admin", "serve"
    if not args.command:
        parser().print_help()
        return 0
    if args.command == "upgrade" and args.version:
        print("按版本号选择未实现，请使用 --file 或配置发布来源。", file=sys.stderr)
        return 2
    if args.command == "upgrade" and args.switch is not None and (args.file or args.signature):
        print("--switch 不能与 --file 或 --signature 同时使用", file=sys.stderr)
        return 2
    if args.command == "upgrade" and args.recover and (
            args.file or args.signature or args.switch is not None
            or args.check or args.allow_downgrade):
        print("--recover 不能与其他升级参数同时使用", file=sys.stderr)
        return 2
    try:
        runner = runner if runner is not None else RealRunner()
        config = load(args.config, runner)
        if args.command == "authserver":
            if args.authserver_action == "install":
                return authdeploy.install(config, args.config, runner, port=args.port,
                                          host=args.host, replace=args.replace)
            if args.authserver_action == "remove":
                return authdeploy.remove(config, args.config, runner, purge=args.purge)
            value = authdeploy.status(config, runner)
            if args.json:
                print(json.dumps(value, ensure_ascii=False))
            else:
                authdeploy.print_status(value)
            return 0 if value["installed"] and value["active"] and value["drift"] is False else 1
        if args.command == "admin":
            from .log import configure

            configure(runner, level=config.node.log_level)
            try:
                admin_server.serve(config)
                return 0
            except OSError:
                print(redact("客户端包托管服务启动失败，请检查监听配置。"), file=sys.stderr)
                return 1
        if args.command == "console":
            return _console(args, config, runner)
        if args.command == "winclient":
            try:
                if args.winclient_action == "publish":
                    value = winclient_publish.publish(config, runner, args.exe, args.manifest,
                                                      args.signature,
                                                      allow_downgrade=args.allow_downgrade)
                    print("客户端包已发布：" + value["version"])
                else:
                    value = winclient_publish.latest(config, runner)
                    print((f"客户端版本：{value['version']}；大小：{value['size']} 字节；"
                           f"发布时间：{value['published_at']}") if value else "尚未托管客户端包")
                return 0
            except (OSError, ValueError):
                print(redact("客户端包操作失败，请检查文件和发布版本。"), file=sys.stderr)
                return 1
        if args.command == "rescue":
            if args.rescue_action == "status":
                print(redact(rescue_state.summary(report.rescue_record(runner))))
            else:
                from .updater.layout import running_package

                refresh(running_package() + "/rescue",
                        rescue_probes.RESCUE + "/exitnode_rescue", rescue_runner)
                print("独立救援程序已更新。")
            return 0
        if args.command == "upgrade":
            try:
                from .updater.upgrade import recover, upgrade

                if args.recover:
                    return recover(config, runner, config_path=args.config)
                if args.signature and not args.file:
                    print("签名路径须与本地升级包一起指定。", file=sys.stderr)
                    return 2
                return upgrade(config, runner, file=args.file, signature=args.signature,
                               check=args.check, config_path=args.config,
                               allow_downgrade=args.allow_downgrade, switch=args.switch)
            except Exception:
                print("更新失败：更新组件异常，请联系维护人员。", file=sys.stderr)
                return 1
        if args.command == "watchdog":
            if args.watchdog_action == "tick":
                return watchdog_tick(config, runner)
            print(redact(json.dumps(watchdog_state.read(config, runner), ensure_ascii=False)))
            return 0
        if args.command == "authsync":
            if args.authsync_action == "tick":
                return authsync.tick(config, runner)
            print(redact(json.dumps(authsync.status(config, runner), ensure_ascii=False)))
            return 0
        if args.command == "publisher":
            if args.publisher_action == "tick":
                return publisher.tick(config, runner)
            if args.publisher_action == "remove":
                publisher.remove(config, runner)
                print("已向路由器申请删除端口映射")
            else:
                print(redact(json.dumps(publisher.status(config, runner), ensure_ascii=False)))
            return 0
        if args.command == "device":
            if args.device_action == "add":
                device.add(config, runner, name=args.name, platform=args.platform, host=args.host)
            elif args.device_action == "export":
                device.export(config, runner, name=args.name, host=args.host)
            elif args.device_action == "revoke":
                device.revoke(config, runner, name=args.name)
                print("设备已停用，服务配置已更新。")
            else:
                rows = device.list_devices(config, runner)
                if args.json:
                    print(redact(json.dumps(rows, ensure_ascii=False)))
                else:
                    for row in rows:
                        print(redact(f"{row['name']} | {row['platform']} | {row['created_at']} | "
                                     + ("已吊销" if row["revoked_at"] else "未吊销")))
            return 0
        if args.command in {"check", "status", "diagnose"}:
            if args.command == "check":
                result = report.check_result(config, runner)
                status = evaluate(result)
            elif args.command == "status":
                status = report.status_result(config, runner)
            else:
                result = report.check_result(config, runner)
            if args.command == "check":
                if args.json:
                    print(json.dumps(result, ensure_ascii=False))
                else:
                    for layer in result["layers"]:
                        print(f"{layer['name']}：{layer['result']}；{layer['reason']}")
            elif args.command == "status":
                if args.json:
                    print(status.to_json())
                else:
                    labels = {State.NORMAL: "正常", State.RECONNECTING: "重连中",
                              State.REAUTH: "需重新授权", State.MANUAL: "需人工处理"}
                    print(labels[status.state] + "：" + status.reason)
                    print("公网 IPv4：" + (status.public_ipv4 or "未取得"))
                    if config.publisher.mode == "upnp":
                        print("入口端口：" + publisher.summary(config, runner))
            else:
                _diagnose(runner, config, result, args.output)
                return 0
            return 0 if status.state == State.NORMAL else 1
        if args.command == "uninstall" and runner.exists(authdeploy.STATE):
            print("这台主机还装着鉴权服务,请先运行 exitnode authserver remove 再撤回节点。")
            return 1
        manifest_path = str(PurePosixPath(config.node.data_dir) / "manifest.json")
        manifest = Manifest(manifest_path, runner)
        if args.command == "init":
            return _install(config, args.config, runner, manifest)
        if args.command == "uninstall":
            publisher.remove(config, runner)
        summary = manifest.rollback(getattr(args, "to_step", None))
        if args.command == "uninstall" and not summary["failed"]:
            if args.purge:
                runner.purge_secrets()
            runner.remove(manifest_path)
            # 保留仍含凭据、日志或其他用户数据的目录。
            try:
                runner.remove(config.node.data_dir)
            except OSError:
                print("数据目录中仍有保留内容，未删除该目录。")
        print(json.dumps(summary, ensure_ascii=False))
        if args.command == "uninstall" and not args.purge:
            print("凭据已保留；只有明确使用清除凭据选项才会删除。")
        return 1 if summary["failed"] else 0
    except (ConfigError, RunnerError, OSError, ValueError) as exc:
        print("操作失败：" + redact(str(exc)), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
