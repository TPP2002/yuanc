"""主机上还跑着别的程序时，给本项目自己的服务留住内存和处理器。

只写本项目名下的三份文件：一个自己的顶层分组，加两处只对 exitnode- 开头的服务生效的附加设置。
不给任何程序设上限，不改全机参数，不碰别人的单元。
"""

import contextlib

SYSTEM = "/etc/systemd/system/"
SLICE = "exitnode.slice"
SLICE_PATH = SYSTEM + SLICE
# systemd 对名字以 exitnode- 开头的每个服务都会读这个目录，所以一份文件管住本项目全部服务。
MEMBER_DIR = SYSTEM + "exitnode-.service.d"
PROXY_DIR = SYSTEM + "exitnode-proxy.service.d"
# 两份附加设置不能同名：更具体的目录里的同名文件会把前缀目录里的那份盖掉。
MEMBER_DROPIN = MEMBER_DIR + "/50-exitnode-slice.conf"
PROXY_DROPIN = PROXY_DIR + "/50-exitnode-resources.conf"
STEP = "资源保底"
PROXY = "exitnode-proxy.service"
# 常驻服务：换分组、换进程属性要重启才生效。其余单元是定时拉起的一次性任务，下次运行自动生效。
LONG_RUNNING = (PROXY, "exitnode-admin.service", "exitnode-console.service",
                "exitnode-authserver.service")

# 真机常驻量（2026-12-11 读数）：隧道 55M、鉴权 32M、托管 8M；保底按常驻量留三到四倍余量。
# 保底只对实际用着的那部分生效，用不到的不占别人的内存。
SLICE_MIN_MB = 384
PROXY_MIN_MB = 256
# 默认分组的权重是 100；只在处理器抢不过来时起作用，平时谁也不受限。
CPU_WEIGHT = 500
# 内核按分数挑进程结束，调到 -900 后隧道排在最后；不用 -1000，隧道自己失控时仍能被结束。
OOM_SCORE_ADJUST = -900

HEADER = "# 由 exitnode init 写入，撤回时删除；不要手改，重跑 init 会按当前程序重写。\n"
FILES = {
    SLICE_PATH: HEADER + (
        "# 本项目各服务共用的分组：主机内存吃紧时，这里用着的内存在保底以内不被回收；\n"
        "# 处理器抢不过来时按权重多分一些。只是保底，不给任何程序设上限。\n"
        "[Unit]\n"
        "Description=出口节点各服务的资源保底\n"
        "\n"
        "[Slice]\n"
        f"MemoryMin={SLICE_MIN_MB}M\n"
        f"CPUWeight={CPU_WEIGHT}\n"),
    MEMBER_DROPIN: HEADER + (
        "# 把本项目的服务放进自己的分组；目录名带 exitnode- 前缀，别的服务不读这里。\n"
        "[Service]\n"
        f"Slice={SLICE}\n"),
    PROXY_DROPIN: HEADER + (
        "# 隧道服务自己的保底：保底以内不被回收、不换出到磁盘；主机内存耗尽要结束进程时排在最后。\n"
        "[Service]\n"
        f"MemoryMin={PROXY_MIN_MB}M\n"
        "MemorySwapMax=0\n"
        f"OOMScoreAdjust={OOM_SCORE_ADJUST}\n"),
}


def present(runner) -> bool:
    return any(runner.exists(path) for path in FILES)


def _active(runner) -> bool:
    try:
        result = runner.run(["systemctl", "is-active", PROXY], check=False)
    except (OSError, RuntimeError):
        return False
    return result.code == 0 and result.out.strip() == "active"


def _settle(runner):
    runner.run(["systemctl", "daemon-reload"])
    # 只重启正在运行的；没装的单元（比如鉴权服务）报找不到，不算错。
    runner.run(["systemctl", "try-restart", *LONG_RUNNING], check=False)


def _delete(runner) -> bool:
    removed = False
    for path in FILES:
        if runner.exists(path):
            runner.remove(path)
            removed = True
    for directory in (MEMBER_DIR, PROXY_DIR):
        # 目录里还有别人放的附加设置时删不掉，留着。
        with contextlib.suppress(OSError):
            runner.remove(directory)
    return removed


def install(runner) -> bool:
    """按当前程序写三份文件并让它生效；内容没变就什么都不做。返回是否有改动。"""
    stale = [path for path, text in FILES.items()
             if not runner.exists(path) or runner.read_file(path) != text]
    if not stale:
        return False
    was_running = _active(runner)
    for directory in (MEMBER_DIR, PROXY_DIR):
        runner.mkdir(directory, 0o755)
    for path in stale:
        runner.write_file(path, FILES[path], 0o644)
    try:
        _settle(runner)
        failure = ("资源保底装上后隧道服务没有起来"
                   if was_running and not _active(runner) else None)
    except (OSError, RuntimeError):
        failure = "资源保底的设置没能生效（重载服务定义失败）"
    if failure is None:
        return True
    # 隧道不能因为这一步断着：撤掉设置，回到装这一步之前的样子。
    _delete(runner)
    for argv in (["systemctl", "daemon-reload"], ["systemctl", "restart", PROXY],
                 ["systemctl", "try-restart", *LONG_RUNNING[1:]]):
        with contextlib.suppress(OSError, RuntimeError):
            runner.run(argv, check=False)
    raise ValueError(failure + "，已撤掉这一步的设置并重新启动隧道服务")


def remove(runner) -> bool:
    """撤掉三份文件并让改动生效；本来就没有则什么都不做。返回是否有改动。"""
    if not _delete(runner):
        return False
    _settle(runner)
    return True


def _show(runner, unit, *names):
    argv = ["systemctl", "show", unit]
    for name in names:
        argv += ["-p", name]
    return dict(line.split("=", 1) for line in runner.run(argv, check=False).out.splitlines()
                if "=" in line)


def check(runner):
    megabyte = 1024 * 1024
    reason = "资源保底没有装上，请重跑 exitnode init"
    ok = False
    try:
        if all(runner.exists(path) for path in FILES):
            reason = ("资源保底已写入但还没生效，请重启隧道服务"
                      "（systemctl restart exitnode-proxy.service）")
            # 读的是 systemd 实际套用的值，不是文件里写的值。
            ok = (_show(runner, PROXY, "Slice", "MemoryMin", "MemorySwapMax", "OOMScoreAdjust")
                  == {"Slice": SLICE, "MemoryMin": str(PROXY_MIN_MB * megabyte),
                      "MemorySwapMax": "0", "OOMScoreAdjust": str(OOM_SCORE_ADJUST)}
                  and _show(runner, SLICE, "MemoryMin", "CPUWeight")
                  == {"MemoryMin": str(SLICE_MIN_MB * megabyte), "CPUWeight": str(CPU_WEIGHT)})
    except (OSError, RuntimeError):
        ok = False
    return {"layer": "resources", "name": STEP, "result": "通过" if ok else "失败",
            "reason": "隧道服务在本项目资源分组里，内存保底和处理器权重已生效" if ok else reason}
