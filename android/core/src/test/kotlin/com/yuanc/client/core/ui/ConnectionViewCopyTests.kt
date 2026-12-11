package com.yuanc.client.core.ui

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.state.MessageKey
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.tunnel.TunnelTexts
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ConnectionViewCopyTests {
    private val ready = PairingStatus.Ready("手机", "昨天", null)

    @Test fun disconnectedWithoutMessage() {
        val s = TunnelSnapshot(state = ConnectionState.Disconnected)
        val h = ConnectionView.hero(s, ready, Busy.None)
        assertEquals("", h.subtitle)
        assertEquals(TextTone.Muted, h.subtitleTone)
        assertNull(ConnectionView.message(s, null))
    }

    @Test fun disconnectedWithMessage() {
        val s = TunnelSnapshot(state = ConnectionState.Disconnected, message = TunnelTexts.INTERRUPTED)
        val h = ConnectionView.hero(s, ready, Busy.None)
        assertEquals("连接中断了", h.subtitle)
        assertEquals(TunnelTexts.INTERRUPTED, h.subtitle)
        assertEquals(TextTone.Bad, h.subtitleTone)
        assertNull(ConnectionView.message(s, null))
    }

    @Test fun connectingAndReconnectingHaveNoSubtitle() {
        val connecting = TunnelSnapshot(state = ConnectionState.Connecting)
        assertEquals("", ConnectionView.hero(connecting, ready, Busy.None).subtitle)
        assertNull(ConnectionView.message(connecting, null))
        val reconnecting = TunnelSnapshot(state = ConnectionState.Reconnecting, message = TunnelTexts.RECOVERING)
        assertEquals("", ConnectionView.hero(reconnecting, ready, Busy.None).subtitle)
        assertNull(ConnectionView.message(reconnecting, null))
    }

    @Test fun connectedSubtitleEmptyAndIconFollowsProtection() {
        val off = ProtectionReading(false, false, "2026-12-11T00:00:00Z")
        val on = off.copy(alwaysOn = true, lockdown = true)
        val s = TunnelSnapshot(state = ConnectionState.Connected, exit = ExitStatus.Verified)
        val unprotected = ConnectionView.hero(s.copy(protection = off), ready, Busy.None)
        assertEquals("", unprotected.subtitle)
        assertEquals(Tone.Warn, unprotected.tile.tone)
        assertNull(ConnectionView.message(s.copy(protection = off), null))
        val protected = ConnectionView.hero(s.copy(protection = on), ready, Busy.None)
        assertEquals("", protected.subtitle)
        assertEquals(Tone.Ok, protected.tile.tone)
    }

    @Test fun guardingNeedsManualShowsShortSubtitleAndTwoButtons() {
        val s = TunnelSnapshot(state = ConnectionState.NeedsManual, message = TunnelTexts.RETRIES_EXHAUSTED, guarding = true)
        val h = ConnectionView.hero(s, ready, Busy.None)
        assertEquals("重连失败，手机上不了网", h.subtitle)
        assertEquals(TextTone.Bad, h.subtitleTone)
        assertEquals(HeroAction.Connect, h.action)
        assertEquals("重新连接", h.actionLabel)
        assertEquals(HeroAction.Disconnect, h.secondary)
        assertEquals("断开", h.secondaryLabel)
        assertNull(ConnectionView.message(s, null))
    }

    @Test fun synonymousTextsAgreeAndDoNotEndWithFullStop() {
        assertEquals(TunnelTexts.INTERRUPTED, TunnelTexts.ALERT_INTERRUPTED)
        assertEquals(TunnelTexts.REVOKED, TunnelTexts.ALERT_REVOKED)
        assertEquals(TunnelTexts.RECOVERY_GAVE_UP, TunnelTexts.ALERT_GAVE_UP)
        assertEquals(TunnelTexts.RETRIES_EXHAUSTED, TunnelTexts.MANUAL_GUARDING)
        assertEquals(TunnelTexts.START_FAILED, TunnelTexts.ABANDONED)
        val texts = mutableListOf<String>()
        MessageKey.entries.forEach { key -> TunnelTexts.messageText(key)?.let { texts += it } }
        texts += listOf(
            TunnelTexts.NO_PAIRING, TunnelTexts.VPN_DENIED, TunnelTexts.VPN_TAKEN,
            TunnelTexts.START_FAILED, TunnelTexts.REVOKED, TunnelTexts.INTERRUPTED,
            TunnelTexts.RECOVERING, TunnelTexts.RETRIES_EXHAUSTED, TunnelTexts.RECOVERY_GAVE_UP,
        )
        texts.forEach { assertFalse(it.endsWith("。"), it) }
    }
}
