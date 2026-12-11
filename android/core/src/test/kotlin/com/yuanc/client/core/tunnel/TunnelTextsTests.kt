package com.yuanc.client.core.tunnel

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.state.ConnectionState
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class TunnelTextsTests {
    @Test fun textAndNotifications() {
        assertEquals("还没导入配对文件", TunnelTexts.NO_PAIRING)
        assertEquals("没拿到 VPN 许可", TunnelTexts.VPN_DENIED)
        assertEquals("VPN 被别的应用占用", TunnelTexts.VPN_TAKEN)
        assertEquals("没能连上", TunnelTexts.START_FAILED)
        assertEquals("连接被关掉了", TunnelTexts.REVOKED)
        assertEquals("连接中断了", TunnelTexts.INTERRUPTED)
        assertEquals("澳洲出口", TunnelTexts.SESSION_NAME)
        assertEquals("连接状态", TunnelTexts.NOTIFICATION_CHANNEL)
        assertEquals("澳洲出口", TunnelTexts.NOTIFICATION_TITLE)
        assertEquals("断开", TunnelTexts.NOTIFICATION_DISCONNECT)
        assertEquals("已连接 · 出口与澳洲节点一致", TunnelTexts.notificationText(TunnelSnapshot(ConnectionState.Connected, ExitStatus.Verified)))
        assertEquals("正在连接", TunnelTexts.notificationText(TunnelSnapshot(state = ConnectionState.Connecting)))
        assertEquals("需要处理", TunnelTexts.notificationText(TunnelSnapshot(state = ConnectionState.NeedsManual)))
    }
    @Test fun allNotificationOutcomes() {
        val cases = mapOf(
            ExitStatus.Unchecked to "已连接 · 正在核验出口",
            ExitStatus.Checking to "已连接 · 正在核验出口",
            ExitStatus.Verified to "已连接 · 出口与澳洲节点一致",
            ExitStatus.Mismatch to "已连接 · 出口与澳洲节点不一致",
            ExitStatus.Unverifiable to "已连接 · 出口无法核验",
        )
        cases.forEach { (status, expected) ->
            assertEquals(expected, TunnelTexts.notificationText(TunnelSnapshot(ConnectionState.Connected, status)))
        }
        assertEquals("正在重连", TunnelTexts.notificationText(TunnelSnapshot(state = ConnectionState.Reconnecting)))
    }
}
