"""安装时把 TCP 拥塞算法设为 BBR，撤回时恢复系统默认。"""

DROPIN = "/etc/sysctl.d/60-exitnode-tcp.conf"
KEY = "net.ipv4.tcp_congestion_control"
RESTORE = "cubic"
AVAILABLE = "/proc/sys/net/ipv4/tcp_available_congestion_control"
STEP = "传输算法"
CONTENT = (
    "# 由 exitnode 安装程序写入,撤回时删除。\n"
    "# 中国到澳洲的线路长、晚高峰丢包,默认的 cubic 遇丢包就降速;BBR 按测到的带宽和时延发包。\n"
    "net.ipv4.tcp_congestion_control = bbr\n"
)


def available(runner) -> bool:
    # 先尝试载入模块，退出值不看：模块可能已内建或已载入。
    runner.run(["modprobe", "tcp_bbr"], check=False)
    text = runner.read_file(AVAILABLE) if runner.exists(AVAILABLE) else ""
    return "bbr" in text.split()


def apply(runner) -> None:
    runner.write_file(DROPIN, CONTENT, 0o644)
    runner.run(["sysctl", "-q", "-p", DROPIN])


def undo(runner) -> None:
    if not runner.exists(DROPIN):
        return
    # 先恢复再删文件：恢复失败就抛，文件留着，下次撤回再试。
    runner.run(["sysctl", "-q", "-w", KEY + "=" + RESTORE])
    runner.remove(DROPIN)
