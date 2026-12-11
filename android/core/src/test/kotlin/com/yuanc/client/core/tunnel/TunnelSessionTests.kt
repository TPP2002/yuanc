package com.yuanc.client.core.tunnel

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.protection.*
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.storage.*
import java.io.File
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class TunnelSessionTests {
    @TempDir lateinit var directory: File
    private var time = 1_000_000L
    private val intent get() = ConnectIntentStore(File(directory, "session"))
    private val protection get() = ProtectionStore(File(directory, "protection"))
    private fun ledger() = RecoveryLedger(File(directory, "session")) { time }
    private fun session(port: FakePort) = TunnelSession(port, intent, ledger(), protection)
    private class Timer(val delay: Long, val action: () -> Unit, var cancelled: Boolean = false)
    private class FakePort : TunnelPort {
        val calls = mutableListOf<String>()
        val snapshots = mutableListOf<TunnelSnapshot>()
        val alerts = mutableListOf<String?>()
        val timers = mutableListOf<Timer>()
        val configs = mutableListOf<String>()
        var held = false
        var permitted = true
        var config: String? = "rendered-config"
        var unreadable = false
        var failures = 0
        val last get() = snapshots.last()
        override fun vpnPermitted() = permitted
        override fun loadConfig(): String? {
            if (unreadable) throw StoredPairingUnreadableException(null)
            return config
        }
        override fun startKernel(config: String) {
            calls.add("start")
            configs.add(config)
            if (failures > 0) { failures--; throw IllegalStateException() }
            held = true
        }
        override fun stopKernel() { calls.add("stop") }
        override fun tunHeld() = held
        override fun releaseTun() { calls.add("release"); held = false }
        override fun schedule(delayMs: Long, action: () -> Unit): () -> Unit {
            val timer = Timer(delayMs, action)
            timers.add(timer)
            return { timer.cancelled = true }
        }
        override fun publish(snapshot: TunnelSnapshot) { snapshots.add(snapshot) }
        override fun alert(text: String?) { alerts.add(text) }
        override fun finish() { calls.add("finish") }
        fun fire() { timers.last().action() }
        fun starts() = calls.count { it == "start" }
    }
    private fun exhaust(s: TunnelSession, p: FakePort) {
        p.failures = 100
        s.kernelDown()
        repeat(11) { p.fire() }
    }
    @Test fun userConnectPublishesBeforeKernelAndKeepsIntent() {
        val p = FakePort()
        session(p).start(StartOrigin.User)
        assertEquals(listOf(ConnectionState.Connecting, ConnectionState.Connected), p.snapshots.map { it.state })
        assertFalse(p.snapshots.first().guarding)
        assertTrue(p.last.guarding)
        assertTrue(intent.wanted)
        assertEquals(listOf("rendered-config"), p.configs)
    }
    @Test fun noPairingFailsAndFinishesWithoutAlert() {
        val p = FakePort().apply { config = null }
        session(p).start(StartOrigin.User)
        assertEquals(ConnectionState.NeedsManual, p.last.state)
        assertEquals(TunnelTexts.NO_PAIRING, p.last.message)
        assertTrue(p.calls.containsAll(listOf("stop", "release", "finish")))
        assertFalse(intent.wanted)
        assertTrue(p.alerts.isEmpty())
    }
    @Test fun unreadableUsesExceptionMessage() {
        val p = FakePort().apply { unreadable = true }
        session(p).start(StartOrigin.User)
        assertEquals(ConnectionState.NeedsManual, p.last.state)
        assertEquals(StoredPairingUnreadableException(null).message, p.last.message)
    }
    @Test fun permissionPrecheck() {
        val p = FakePort().apply { permitted = false }
        session(p).start(StartOrigin.User)
        assertEquals(TunnelTexts.VPN_TAKEN, p.last.message)
        assertEquals(ConnectionState.NeedsManual, p.last.state)
        assertEquals(0, p.starts())
    }
    @Test fun systemPrecheckAlerts() {
        val p = FakePort().apply { config = null }
        session(p).start(StartOrigin.System)
        assertEquals(listOf(TunnelTexts.ALERT_INTERRUPTED), p.alerts)
    }
    @Test fun firstAttemptAbandonsAfterFourStarts() {
        val p = FakePort().apply { failures = 100 }
        session(p).start(StartOrigin.User)
        repeat(3) { p.fire() }
        assertEquals(4, p.starts())
        assertEquals(listOf(2000L, 4000L, 8000L), p.timers.map { it.delay })
        assertEquals(ConnectionState.Disconnected, p.last.state)
        assertEquals(TunnelTexts.ABANDONED, p.last.message)
        assertTrue(p.calls.containsAll(listOf("release", "finish")))
        assertFalse(intent.wanted)
        assertTrue(p.alerts.isEmpty())
    }
    @Test fun thirdAttemptSuccessDisablesFirstAttemptLimit() {
        val p = FakePort().apply { failures = 2 }
        val s = session(p)
        s.start(StartOrigin.User)
        repeat(2) { p.fire() }
        assertEquals(ConnectionState.Connected, p.last.state)
        p.failures = 100
        s.kernelDown()
        repeat(3) { p.fire() }
        assertEquals(16000L, p.timers.last().delay)
        assertEquals(ConnectionState.Reconnecting, p.last.state)
        assertFalse(p.calls.contains("finish"))
    }
    @Test fun kernelDownKeepsTunAndSuccessfulRetryResetsDelay() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        p.calls.clear()
        s.kernelDown()
        assertTrue(p.calls.contains("stop"))
        assertFalse(p.calls.contains("release"))
        assertEquals(ConnectionState.Reconnecting, p.last.state)
        assertTrue(p.last.guarding)
        p.fire()
        assertEquals(ConnectionState.Connected, p.last.state)
        s.kernelDown()
        assertEquals(listOf(2000L, 2000L), p.timers.map { it.delay })
    }
    @Test fun allRetriesExhaustedKeepsGuardAndService() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        exhaust(s, p)
        assertEquals(listOf(2000L, 4000L, 8000L, 16000L, 32000L) + List(6) { 60000L }, p.timers.map { it.delay })
        assertEquals(ConnectionState.NeedsManual, p.last.state)
        assertEquals(TunnelTexts.RETRIES_EXHAUSTED, p.last.message)
        assertTrue(p.last.guarding)
        assertFalse(p.calls.contains("release"))
        assertFalse(p.calls.contains("finish"))
        assertEquals(TunnelTexts.MANUAL_GUARDING, TunnelTexts.notificationText(p.last))
    }
    @Test fun onlyUserCanRestartManualGuard() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        exhaust(s, p)
        val count = p.starts()
        val timers = p.timers.size
        s.start(StartOrigin.System)
        s.start(StartOrigin.Recovery)
        assertEquals(count, p.starts())
        assertEquals(timers, p.timers.size)
        p.failures = 0
        s.start(StartOrigin.User)
        assertEquals(ConnectionState.Connecting, p.snapshots[p.snapshots.lastIndex - 1].state)
        assertEquals(ConnectionState.Connected, p.last.state)
    }
    @Test fun disconnectCancelsAndInvalidatesOldTimer() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        s.kernelDown()
        val old = p.timers.last()
        val count = p.starts()
        s.userDisconnect()
        assertTrue(old.cancelled)
        old.action()
        assertEquals(count, p.starts())
        assertEquals(ConnectionState.Disconnected, p.last.state)
        assertNull(p.last.message)
        assertTrue(p.calls.containsAll(listOf("release", "finish")))
        assertFalse(intent.wanted)
    }
    @Test fun revokeAlertsAndFinishes() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        s.revoked()
        assertEquals(ConnectionState.Disconnected, p.last.state)
        assertEquals(TunnelTexts.REVOKED, p.last.message)
        assertEquals(TunnelTexts.ALERT_REVOKED, p.alerts.last())
        assertTrue(p.calls.containsAll(listOf("release", "finish")))
        assertFalse(intent.wanted)
    }
    @Test fun recoveryStartsAsReconnectingAndClearsMessage() {
        val p = FakePort()
        session(p).start(StartOrigin.Recovery)
        assertEquals(ConnectionState.Reconnecting, p.snapshots.first().state)
        assertEquals(TunnelTexts.RECOVERING, p.snapshots.first().message)
        assertEquals(ConnectionState.Connected, p.last.state)
        assertNull(p.last.message)
        assertEquals(listOf<String?>(null), p.alerts)
    }
    @Test fun sixthRecoveryGivesUpAndWindowExpires() {
        repeat(5) { session(FakePort()).start(StartOrigin.Recovery) }
        val p = FakePort()
        session(p).start(StartOrigin.Recovery)
        assertEquals(ConnectionState.NeedsManual, p.last.state)
        assertEquals(TunnelTexts.RECOVERY_GAVE_UP, p.last.message)
        assertEquals(listOf(TunnelTexts.ALERT_GAVE_UP), p.alerts)
        assertEquals(0, p.starts())
        assertFalse(intent.wanted)
        assertTrue(p.calls.contains("finish"))
        time += RecoveryLedger.WINDOW_MS + 1
        val next = FakePort()
        session(next).start(StartOrigin.Recovery)
        assertEquals(ConnectionState.Connected, next.last.state)
    }
    @Test fun userClearsRecoveryLedger() {
        repeat(5) { session(FakePort()).start(StartOrigin.Recovery) }
        session(FakePort()).start(StartOrigin.User)
        val p = FakePort()
        session(p).start(StartOrigin.Recovery)
        assertEquals(ConnectionState.Connected, p.last.state)
    }
    @Test fun systemFirstAttemptDoesNotAbandon() {
        val p = FakePort().apply { failures = 100 }
        session(p).start(StartOrigin.System)
        repeat(3) { p.fire() }
        assertEquals(4, p.starts())
        assertEquals(ConnectionState.Reconnecting, p.last.state)
        assertEquals(16000L, p.timers.last().delay)
    }
    @Test fun protectionSavedOnlyWhileTunHeld() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        val on = ProtectionReading(true, true, "2026-12-11T00:00:00Z")
        s.protectionRead(on)
        assertEquals(on, p.last.protection)
        assertEquals(on, protection.load())
        s.userDisconnect()
        s.protectionRead(on.copy(lockdown = false))
        assertNull(p.last.protection)
        assertEquals(on, protection.load())
    }
    @Test fun duplicateConnectIgnored() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        s.start(StartOrigin.User)
        assertEquals(1, p.starts())
    }
    @Test fun exitOnlyPublishedWhileConnected() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        s.exitUpdate(ExitStatus.Verified, "hint", "203.0.113.9")
        assertEquals(ExitStatus.Verified, p.last.exit)
        assertEquals("hint", p.last.hint)
        assertEquals("203.0.113.9", p.last.exitIp)
        s.kernelDown()
        s.exitUpdate(ExitStatus.Mismatch, "ignored", "203.0.113.8")
        assertEquals(ExitStatus.Unchecked, p.last.exit)
        assertNull(p.last.hint)
        assertNull(p.last.exitIp)
    }
    @Test fun destroyedReleasesAndPublishesInterruption() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        s.destroyed()
        assertEquals(ConnectionState.Disconnected, p.last.state)
        assertEquals(TunnelTexts.INTERRUPTED, p.last.message)
        assertTrue(p.calls.containsAll(listOf("stop", "release")))
        assertFalse(p.calls.contains("finish"))
        assertFalse(intent.wanted)
    }
    @Test fun oldTimerCannotAffectNewRound() {
        val p = FakePort()
        val s = session(p)
        s.start(StartOrigin.User)
        s.kernelDown()
        val old = p.timers.last()
        s.userDisconnect()
        s.start(StartOrigin.User)
        val count = p.starts()
        old.action()
        assertEquals(count, p.starts())
        assertEquals(ConnectionState.Connected, p.last.state)
    }
    @Test fun failedPrecheckCanBeRetriedByUser() {
        val p = FakePort().apply { config = null }
        val s = session(p)
        s.start(StartOrigin.User)
        p.config = "fixed"
        s.start(StartOrigin.User)
        assertEquals(ConnectionState.Connected, p.last.state)
        assertEquals(listOf("fixed"), p.configs)
    }
}
