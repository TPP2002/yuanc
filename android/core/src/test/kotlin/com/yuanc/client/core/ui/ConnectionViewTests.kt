package com.yuanc.client.core.ui

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.tunnel.TunnelSnapshot
import java.time.ZoneId
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ConnectionViewTests {
    private val ready = PairingStatus.Ready("手机", "昨天", null)
    private fun hero(state: ConnectionState, exit: ExitStatus = ExitStatus.Unchecked) = ConnectionView.hero(TunnelSnapshot(state, exit), ready, Busy.None)
    @Test fun absent() { assertEquals("需要导入配对文件", ConnectionView.hero(TunnelSnapshot(), PairingStatus.None, Busy.None).title) }
    @Test fun unreadable() { assertEquals("需要重新导入", ConnectionView.hero(TunnelSnapshot(), PairingStatus.Unreadable, Busy.None).title) }
    @Test fun disconnected() { assertEquals("未连接", hero(ConnectionState.Disconnected).title) }
    @Test fun connecting() { assertEquals("正在连接", hero(ConnectionState.Connecting).title) }
    @Test fun connected() { assertEquals("所有应用都从澳洲出口上网", hero(ConnectionState.Connected).subtitle) }
    @Test fun mismatch() { assertEquals("出口与澳洲节点不一致，请联系管理员", hero(ConnectionState.Connected, ExitStatus.Mismatch).subtitle) }
    @Test fun unverifiable() { assertEquals("出口无法核验（隧道内暂无回应）", hero(ConnectionState.Connected, ExitStatus.Unverifiable).subtitle) }
    @Test fun reconnecting() { assertEquals("正在重连", hero(ConnectionState.Reconnecting).title) }
    @Test fun needsLogin() { assertEquals("需要重新登录", hero(ConnectionState.NeedsLogin).title) }
    @Test fun needsManual() { assertEquals("需要处理", hero(ConnectionState.NeedsManual).title) }
    @Test fun activeIgnoresMissingPairing() {
        assertEquals("正在连接", ConnectionView.hero(TunnelSnapshot(state = ConnectionState.Connecting), PairingStatus.None, Busy.None).title)
        assertTrue(ConnectionView.active(ConnectionState.Reconnecting))
        assertFalse(ConnectionView.active(ConnectionState.NeedsLogin))
    }
    @Test fun busyButtons() {
        val snapshot = TunnelSnapshot()
        assertEquals("正在连接", ConnectionView.hero(snapshot, ready, Busy.Connecting).actionLabel)
        assertTrue(ConnectionView.hero(snapshot, ready, Busy.Connecting).actionBusy)
        assertEquals("连接", ConnectionView.hero(snapshot, ready, Busy.Disconnecting).actionLabel)
        assertFalse(ConnectionView.hero(snapshot, ready, Busy.Disconnecting).actionEnabled)
        assertEquals("正在导入", ConnectionView.hero(snapshot, PairingStatus.None, Busy.Importing).actionLabel)
        assertEquals("正在断开", ConnectionView.hero(TunnelSnapshot(state = ConnectionState.Connected), ready, Busy.Disconnecting).actionLabel)
    }
    @Test fun messages() {
        val connected = TunnelSnapshot(ConnectionState.Connected, ExitStatus.Mismatch, "提示", "消息")
        assertEquals(MessageLine("本地", TextTone.Bad), ConnectionView.message(connected, "本地"))
        assertEquals(MessageLine("提示", TextTone.Bad), ConnectionView.message(connected, null))
        assertEquals(MessageLine("消息", TextTone.Bad), ConnectionView.message(TunnelSnapshot(message = "消息"), null))
        assertNull(ConnectionView.message(TunnelSnapshot(), null))
    }
    @Test fun exitRows() {
        assertEquals("待检测", ConnectionView.exitRow(TunnelSnapshot()).value)
        assertEquals("核验中…", ConnectionView.exitRow(TunnelSnapshot(state = ConnectionState.Connected)).value)
        assertEquals("与澳洲节点一致", ConnectionView.exitRow(TunnelSnapshot(ConnectionState.Connected, ExitStatus.Verified, exitIp = "1.2.3.4")).value)
        assertEquals("与澳洲节点不一致", ConnectionView.exitRow(TunnelSnapshot(ConnectionState.Connected, ExitStatus.Mismatch)).value)
        assertEquals("无法核验（隧道内暂无回应）", ConnectionView.exitRow(TunnelSnapshot(ConnectionState.Connected, ExitStatus.Unverifiable)).value)
    }
    @Test fun pairingRows() {
        val zone = ZoneId.of("UTC")
        assertEquals("还没导入", ConnectionView.pairingRow(PairingStatus.None, zone).value)
        assertEquals("读不出来，请重新导入", ConnectionView.pairingRow(PairingStatus.Unreadable, zone).value)
        assertEquals("手机", ConnectionView.pairingRow(ready, zone).value)
        assertEquals(Tone.Warn, ConnectionView.pairingRow(ready.copy(warning = "警告"), zone).tile.tone)
    }
    @Test fun badges() {
        assertEquals("自用模式", ConnectionView.modeBadge(ready))
        assertEquals("未配置", ConnectionView.modeBadge(PairingStatus.None))
    }
}
