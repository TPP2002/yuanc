package com.yuanc.client.core.tunnel

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.protection.ProtectionStore
import com.yuanc.client.core.state.*
import com.yuanc.client.core.storage.ConnectIntentStore
import com.yuanc.client.core.storage.StoredPairingUnreadableException

enum class StartOrigin { User, System, Recovery }
interface TunnelPort {
    fun vpnPermitted(): Boolean
    fun loadConfig(): String?
    fun startKernel(config: String)
    fun stopKernel()
    fun tunHeld(): Boolean
    fun releaseTun()
    fun schedule(delayMs: Long, action: () -> Unit): () -> Unit
    fun publish(snapshot: TunnelSnapshot)
    fun alert(text: String?)
    fun finish()
}

class TunnelSession(
    private val port: TunnelPort,
    private val intent: ConnectIntentStore,
    private val ledger: RecoveryLedger,
    private val protectionStore: ProtectionStore,
) {
    private var machine = ConnectionStateMachine()
    private var displayState: ConnectionState? = null
    private var recovery = false
    private var firstAttempt = false
    private var firstBackoffs = 0
    private var config = ""
    private var message: String? = null
    private var exit = ExitStatus.Unchecked
    private var hint: String? = null
    private var exitIp: String? = null
    private var protection: ProtectionReading? = null
    private var last: TunnelSnapshot? = null
    private var timerVersion = 0L
    private var cancelBackoff: (() -> Unit)? = null

    fun start(origin: StartOrigin) {
        if (active() || (origin != StartOrigin.User && port.tunHeld())) { publish(); return }
        cancelTimer()
        displayState = null
        if (origin == StartOrigin.Recovery && ledger.record() > RecoveryLedger.LIMIT) {
            port.releaseTun()
            machine = ConnectionStateMachine()
            intent.set(false)
            displayState = ConnectionState.NeedsManual
            message = TunnelTexts.RECOVERY_GAVE_UP
            publish()
            port.alert(TunnelTexts.ALERT_GAVE_UP)
            port.finish()
            return
        }
        if (origin == StartOrigin.User) ledger.clear()
        if (!port.vpnPermitted()) { precheckFailed(origin, TunnelTexts.VPN_TAKEN); return }
        val loaded = try { port.loadConfig() } catch (error: StoredPairingUnreadableException) {
            precheckFailed(origin, error.message)
            return
        }
        if (loaded == null) { precheckFailed(origin, TunnelTexts.NO_PAIRING); return }
        config = loaded
        firstAttempt = origin == StartOrigin.User && !port.tunHeld()
        firstBackoffs = 0
        recovery = origin == StartOrigin.Recovery
        intent.set(true)
        message = if (recovery) TunnelTexts.RECOVERING else null
        send(ConnectionEventKind.UserConnect)
        send(ConnectionEventKind.SessionOk)
        publish()
    }

    fun userDisconnect() {
        cancelTimer()
        displayState = null
        send(ConnectionEventKind.UserDisconnect)
        intent.set(false)
        ledger.clear()
        message = null
        publish()
        port.alert(null)
        port.finish()
    }

    fun kernelDown() {
        if (active()) send(ConnectionEventKind.TunnelDown)
        publish()
    }

    fun revoked() {
        cancelTimer()
        port.stopKernel()
        port.releaseTun()
        machine = ConnectionStateMachine()
        displayState = null
        intent.set(false)
        message = TunnelTexts.REVOKED
        publish()
        port.alert(TunnelTexts.ALERT_REVOKED)
        port.finish()
    }

    fun exitUpdate(status: ExitStatus, hint: String?, exitIp: String?) {
        if (machine.state == ConnectionState.Connected) {
            exit = status
            this.hint = hint
            this.exitIp = exitIp
        }
        publish()
    }

    fun protectionRead(reading: ProtectionReading) {
        if (port.tunHeld()) {
            protection = reading
            protectionStore.save(reading)
        }
        publish()
    }

    fun destroyed() {
        cancelTimer()
        if (active() || port.tunHeld()) {
            port.stopKernel()
            port.releaseTun()
            machine = ConnectionStateMachine()
            displayState = null
            intent.set(false)
            message = TunnelTexts.INTERRUPTED
        }
        publish()
    }

    private fun active() = machine.state in listOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)
    private fun precheckFailed(origin: StartOrigin, text: String?) {
        port.stopKernel()
        port.releaseTun()
        machine = ConnectionStateMachine()
        intent.set(false)
        displayState = ConnectionState.NeedsManual
        message = text
        publish()
        if (origin != StartOrigin.User) port.alert(TunnelTexts.ALERT_INTERRUPTED)
        port.finish()
    }

    private fun send(kind: ConnectionEventKind) {
        val before = machine.state
        val transition = machine.handle(ConnectionEvent(kind))
        if (before != ConnectionState.Connected && transition.state == ConnectionState.Connected) {
            firstAttempt = false
            message = null
            port.alert(null)
        }
        if (transition.state != ConnectionState.Connected) {
            exit = ExitStatus.Unchecked
            hint = null
            exitIp = null
        }
        for (effect in transition.effects) {
            when (effect.kind) {
                EffectKind.StartTunnel -> {
                    publish()
                    val started = try { port.startKernel(config); true } catch (_: Exception) { false }
                    send(if (started) ConnectionEventKind.TunnelUp else ConnectionEventKind.TunnelDown)
                }
                EffectKind.StopTunnel -> port.stopKernel()
                EffectKind.RemoveKillSwitch -> port.releaseTun()
                EffectKind.ApplyKillSwitch -> Unit
                EffectKind.ShowMessage -> TunnelTexts.messageText(checkNotNull(effect.message))?.let { message = it }
                EffectKind.ScheduleBackoff -> schedule(checkNotNull(effect.delayMs))
            }
        }
    }

    private fun schedule(delayMs: Long) {
        if (firstAttempt && firstBackoffs >= 3) {
            send(ConnectionEventKind.AttemptAbandoned)
            port.releaseTun()
            intent.set(false)
            message = TunnelTexts.ABANDONED
            publish()
            port.finish()
            return
        }
        if (firstAttempt) firstBackoffs++
        cancelTimer()
        val version = timerVersion
        var pending = true
        val cancel = port.schedule(delayMs) {
            if (pending && version == timerVersion) {
                pending = false
                cancelBackoff = null
                send(ConnectionEventKind.BackoffElapsed)
                publish()
            }
        }
        cancelBackoff = { pending = false; cancel() }
    }

    private fun cancelTimer() {
        timerVersion++
        cancelBackoff?.invoke()
        cancelBackoff = null
    }

    private fun publish() {
        val state = displayState ?: if (recovery && machine.state == ConnectionState.Connecting) ConnectionState.Reconnecting else machine.state
        val connected = state == ConnectionState.Connected
        val guarding = port.tunHeld()
        if (!guarding) protection = null
        val snapshot = TunnelSnapshot(state, if (connected) exit else ExitStatus.Unchecked,
            if (connected) hint else null, message, if (connected) exitIp else null, guarding, if (guarding) protection else null)
        if (snapshot != last) { last = snapshot; port.publish(snapshot) }
    }
}
