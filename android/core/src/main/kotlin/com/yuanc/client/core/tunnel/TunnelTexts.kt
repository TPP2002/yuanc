package com.yuanc.client.core.tunnel

import com.yuanc.client.core.state.ConnectionState

object TunnelTexts {
    const val NO_PAIRING = "还没有导入配对文件，先导入再连接。"
    const val VPN_DENIED = "没拿到系统的 VPN 许可。再点「连接」并在系统弹窗里允许。"
    const val VPN_TAKEN = "别的 VPN 应用占用了 VPN。再点「连接」并在系统弹窗里允许。"
    const val START_FAILED = "连接没能启动，请再点一次「连接」。"
    const val REVOKED = "VPN 被系统或别的应用关掉了。"
    const val INTERRUPTED = "连接意外中断了，请重新连接。"
    const val SESSION_NAME = "澳洲出口"
    const val NOTIFICATION_CHANNEL = "连接状态"
    const val NOTIFICATION_TITLE = "澳洲出口"
    const val NOTIFICATION_DISCONNECT = "断开"
    fun notificationText(snapshot: TunnelSnapshot): String =
        if (snapshot.state == ConnectionState.Connected) "已连接 · " + snapshot.exit.label else snapshot.state.label
}
