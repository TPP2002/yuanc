package com.yuanc.client.core.ui

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.tunnel.TunnelSnapshot
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ConnectionViewProtectionTests {
    private val on = ProtectionReading(true, true, "2026-12-11T00:00:00Z")
    private val off = on.copy(lockdown = false)
    private val ready = PairingStatus.Ready("手机", null, null)
    private val connected = TunnelSnapshot(state = ConnectionState.Connected)
    private val manual = TunnelSnapshot(state = ConnectionState.NeedsManual, guarding = true)
    private fun row(s: TunnelSnapshot, last: ProtectionReading? = null) = ConnectionView.protectionRow(s, last)
    @Test fun activeChecking() {
        assertEquals(StatusRow(TileSpec(Tone.Info, Glyph.Dots), ViewTexts.PROTECTION, null, ViewTexts.PROTECTION_CHECKING, null, TextTone.Plain), row(connected))
        assertEquals(row(connected), row(manual))
    }
    @Test fun activeProtected() { assertEquals(StatusRow(TileSpec(Tone.Ok, Glyph.Check), ViewTexts.PROTECTION, null, ViewTexts.PROTECTION_ON, null, TextTone.Plain), row(connected.copy(protection = on))) }
    @Test fun activeUnprotected() { assertEquals(StatusRow(TileSpec(Tone.Warn, Glyph.Bang), ViewTexts.PROTECTION, null, ViewTexts.PROTECTION_OFF, null, TextTone.Warn, RowAction.OpenVpnSettings), row(connected.copy(protection = off))) }
    @Test fun neverConnected() { assertEquals(StatusRow(TileSpec(Tone.N, Glyph.Ring), ViewTexts.PROTECTION, null, ViewTexts.NEVER_CONNECTED, null, TextTone.Plain), row(TunnelSnapshot())) }
    @Test fun lastProtected() { assertEquals(StatusRow(TileSpec(Tone.N, Glyph.Check), ViewTexts.PROTECTION, null, ViewTexts.LAST_ON, null, TextTone.Plain), row(TunnelSnapshot(), on)) }
    @Test fun lastUnprotected() { assertEquals(StatusRow(TileSpec(Tone.Warn, Glyph.Bang), ViewTexts.PROTECTION, null, ViewTexts.LAST_OFF, null, TextTone.Warn, RowAction.OpenVpnSettings), row(TunnelSnapshot(), off)) }
    @Test fun unprotectedHero() {
        val h = ConnectionView.hero(connected.copy(protection = off), ready, Busy.None)
        assertEquals(TileSpec(Tone.Warn, Glyph.Check, filled = true), h.tile)
        assertEquals(ViewTexts.CONNECTED, h.title)
        assertEquals(ViewTexts.UNPROTECTED_SUB, h.subtitle)
        assertEquals(TextTone.Warn, h.subtitleTone)
    }
    @Test fun mismatchOverridesProtectionWarning() {
        val h = ConnectionView.hero(connected.copy(exit = ExitStatus.Mismatch, protection = off), ready, Busy.None)
        assertEquals(ViewTexts.MISMATCH_SUB, h.subtitle)
        assertEquals(TextTone.Bad, h.subtitleTone)
        assertEquals(Tone.Ok, h.tile.tone)
    }
    @Test fun protectedHeroUnchanged() {
        assertEquals(ConnectionView.hero(connected, ready, Busy.None), ConnectionView.hero(connected.copy(protection = on), ready, Busy.None))
    }
    @Test fun manualGuardHasTwoButtonsAndBusyLabels() {
        val h = ConnectionView.hero(manual, ready, Busy.None)
        assertEquals(HeroAction.Connect, h.action)
        assertEquals(ViewTexts.RECONNECT, h.actionLabel)
        assertEquals(HeroAction.Disconnect, h.secondary)
        assertEquals(ViewTexts.DISCONNECT, h.secondaryLabel)
        assertEquals(ViewTexts.NEED_MANUAL, h.title)
        val c = ConnectionView.hero(manual, ready, Busy.Connecting)
        assertEquals(ViewTexts.CONNECTING, c.actionLabel)
        val d = ConnectionView.hero(manual, ready, Busy.Disconnecting)
        assertEquals(ViewTexts.DISCONNECTING, d.secondaryLabel)
        Busy.entries.filter { it != Busy.None }.forEach { assertFalse(ConnectionView.hero(manual, ready, it).actionEnabled) }
    }
    @Test fun messagePriority() {
        val s = connected.copy(protection = off, hint = "hint", exit = ExitStatus.Mismatch)
        assertEquals(MessageLine("local", TextTone.Bad), ConnectionView.message(s, "local"))
        assertEquals(MessageLine("hint", TextTone.Bad), ConnectionView.message(s, null))
        assertEquals(MessageLine(ViewTexts.UNPROTECTED_DETAIL, TextTone.Warn), ConnectionView.message(s.copy(hint = null), null))
        assertEquals(MessageLine(ViewTexts.GUARDING_DETAIL, TextTone.Warn), ConnectionView.message(manual.copy(message = "ignored"), null))
        assertEquals(MessageLine("recovering", TextTone.Warn), ConnectionView.message(TunnelSnapshot(state = ConnectionState.Reconnecting, message = "recovering"), null))
        assertEquals(MessageLine("error", TextTone.Bad), ConnectionView.message(TunnelSnapshot(message = "error"), null))
    }
    @Test fun pairingLockedByActiveOrGuarding() {
        ConnectionState.entries.forEach {
            assertEquals(ConnectionView.active(it), ConnectionView.locksPairing(TunnelSnapshot(state = it)))
            assertTrue(ConnectionView.locksPairing(TunnelSnapshot(state = it, guarding = true)))
        }
    }
    @Test fun confirmOnlyForLockdown() {
        assertFalse(ConnectionView.confirmDisconnect(connected))
        assertFalse(ConnectionView.confirmDisconnect(connected.copy(protection = on.copy(lockdown = false))))
        assertTrue(ConnectionView.confirmDisconnect(connected.copy(protection = on)))
        assertTrue(ConnectionView.confirmDisconnect(connected.copy(protection = on.copy(alwaysOn = false))))
    }
}
