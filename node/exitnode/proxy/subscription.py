"""Android VPN profile and an explicitly credential-bearing VLESS share link."""

from urllib.parse import quote, urlencode

from .client_config import render_client_windows
from .context import ProxyContext
from .registry import Device


def render_android_subscription(ctx: ProxyContext, device: Device) -> dict:
    # SFA provides the VPN interface. No app exclusions or HTTP proxy bypasses.
    config = render_client_windows(ctx, device)
    tun = config["inbounds"][0]
    tun["platform"] = {"http_proxy": {"enabled": False}}
    # 安卓的虚拟网卡只配 IPv4 地址:IPv6 由系统拦;配了 IPv6 地址,连接库开 IPv6 接收端口要等 1 秒重试(docs/开工须知-安卓.md §6)。
    tun["address"] = [item for item in tun["address"] if ":" not in item]
    return config


def vless_link(ctx: ProxyContext, device: Device) -> str:
    config = render_client_windows(ctx, device)
    main = config["outbounds"][0]
    params = urlencode({
        "encryption": "none", "security": "reality", "type": "tcp",
        "flow": "xtls-rprx-vision", "sni": ctx.sni, "fp": "chrome",
        "pbk": ctx.reality.public_key, "sid": ctx.reality.short_id,
    })
    return (
        f"vless://{device.uuid}@{main['server']}:{ctx.reality_port}?{params}"
        f"#{quote(device.name, safe='')}"
    )
