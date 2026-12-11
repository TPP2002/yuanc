package com.yuanc.client.core.state

import com.yuanc.client.core.session.AuthResult

enum class ConnectionEventKind { UserConnect, UserDisconnect, SessionOk, SessionExpired, AuthRejected, TunnelUp, TunnelDown, BackoffElapsed, OperationFailed, AttemptAbandoned }
enum class EffectKind { StartTunnel, StopTunnel, ApplyKillSwitch, RemoveKillSwitch, ScheduleBackoff, ShowMessage }
enum class MessageKey { VerifyingLogin, ReverifyingLogin, OperationFailed, LoginExpired, CredentialsUnusable, RetriesExhausted, AccountDisabled, DeviceLimit, DeviceRevoked, InvalidParameters, ServerError }
data class ConnectionEvent(val kind: ConnectionEventKind, val authResult: AuthResult? = null)
data class ConnectionEffect(val kind: EffectKind, val delayMs: Long? = null, val message: MessageKey? = null)
data class Transition(val state: ConnectionState, val effects: List<ConnectionEffect>)

class ConnectionStateMachine {
    private val backoffSeconds = listOf(2, 4, 8, 16, 32, 60)
    private var retriesScheduled = 0
    private var capRetriesScheduled = 0
    private var awaitingBackoff = false
    var state = ConnectionState.Disconnected
        private set
    var killSwitchRequired = false
        private set
    var hasSession = false
        private set

    fun handle(input: ConnectionEvent): Transition {
        val effects = mutableListOf<ConnectionEffect>()
        if (input.kind == ConnectionEventKind.UserDisconnect || input.kind == ConnectionEventKind.AttemptAbandoned) {
            state = ConnectionState.Disconnected
            hasSession = false
            killSwitchRequired = false
            resetBackoff()
            effects.add(ConnectionEffect(EffectKind.StopTunnel))
            if (input.kind == ConnectionEventKind.UserDisconnect) effects.add(ConnectionEffect(EffectKind.RemoveKillSwitch))
            return Transition(state, effects)
        }
        if (input.kind == ConnectionEventKind.UserConnect) {
            if (state in listOf(ConnectionState.Disconnected, ConnectionState.NeedsLogin, ConnectionState.NeedsManual)) {
                state = ConnectionState.Connecting
                hasSession = false
                resetBackoff()
                effects.add(ConnectionEffect(EffectKind.ShowMessage, message = MessageKey.VerifyingLogin))
            }
            return Transition(state, effects)
        }
        if (state == ConnectionState.Disconnected && input.kind != ConnectionEventKind.OperationFailed) return Transition(state, effects)
        when (input.kind) {
            ConnectionEventKind.OperationFailed -> {
                state = ConnectionState.NeedsManual
                awaitingBackoff = false
                hasSession = false
                effects.add(ConnectionEffect(EffectKind.StopTunnel))
                effects.add(ConnectionEffect(EffectKind.ShowMessage, message = MessageKey.OperationFailed))
            }
            ConnectionEventKind.SessionExpired -> requireLogin(effects, MessageKey.LoginExpired)
            ConnectionEventKind.AuthRejected -> {
                val result = input.authResult
                require(result != null && result != AuthResult.Ok) { "鉴权拒绝事件必须携带失败结果。" }
                hasSession = false
                effects.add(ConnectionEffect(EffectKind.StopTunnel))
                when (result) {
                    AuthResult.Network, AuthResult.RateLimited -> if (active()) scheduleRetry(effects)
                    AuthResult.InvalidToken, AuthResult.Expired, AuthResult.InviteNotFound -> requireLogin(effects, MessageKey.CredentialsUnusable, false)
                    else -> {
                        state = ConnectionState.NeedsManual
                        awaitingBackoff = false
                        val key = when (result) {
                            AuthResult.Disabled -> MessageKey.AccountDisabled
                            AuthResult.DeviceLimit -> MessageKey.DeviceLimit
                            AuthResult.Revoked -> MessageKey.DeviceRevoked
                            AuthResult.InvalidParameters -> MessageKey.InvalidParameters
                            else -> MessageKey.ServerError
                        }
                        effects.add(ConnectionEffect(EffectKind.ShowMessage, message = key))
                    }
                }
            }
            ConnectionEventKind.SessionOk -> if (state in listOf(ConnectionState.Connecting, ConnectionState.Reconnecting) && !hasSession) {
                hasSession = true
                awaitingBackoff = false
                killSwitchRequired = true
                effects.add(ConnectionEffect(EffectKind.ApplyKillSwitch))
                effects.add(ConnectionEffect(EffectKind.StartTunnel))
            }
            ConnectionEventKind.TunnelUp -> if (hasSession && !awaitingBackoff && state in listOf(ConnectionState.Connecting, ConnectionState.Reconnecting)) {
                state = ConnectionState.Connected
                resetBackoff()
            }
            ConnectionEventKind.TunnelDown -> if (active() && !awaitingBackoff) {
                effects.add(ConnectionEffect(EffectKind.StopTunnel))
                scheduleRetry(effects)
            }
            ConnectionEventKind.BackoffElapsed -> if (state == ConnectionState.Reconnecting && awaitingBackoff) {
                awaitingBackoff = false
                effects.add(if (hasSession) ConnectionEffect(EffectKind.StartTunnel)
                    else ConnectionEffect(EffectKind.ShowMessage, message = MessageKey.ReverifyingLogin))
            }
            else -> Unit
        }
        return Transition(state, effects.toList())
    }
    private fun active() = state in listOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)
    private fun scheduleRetry(effects: MutableList<ConnectionEffect>) {
        if (awaitingBackoff) return
        if (capRetriesScheduled >= 6) {
            state = ConnectionState.NeedsManual
            effects.add(ConnectionEffect(EffectKind.ShowMessage, message = MessageKey.RetriesExhausted))
            return
        }
        state = ConnectionState.Reconnecting
        val seconds = backoffSeconds[minOf(retriesScheduled, backoffSeconds.lastIndex)]
        retriesScheduled++
        if (seconds == 60) capRetriesScheduled++
        awaitingBackoff = true
        effects.add(ConnectionEffect(EffectKind.ScheduleBackoff, delayMs = seconds * 1000L))
    }
    private fun requireLogin(effects: MutableList<ConnectionEffect>, key: MessageKey, stop: Boolean = true) {
        hasSession = false
        awaitingBackoff = false
        state = ConnectionState.NeedsLogin
        if (stop) effects.add(ConnectionEffect(EffectKind.StopTunnel))
        effects.add(ConnectionEffect(EffectKind.ShowMessage, message = key))
    }
    private fun resetBackoff() {
        retriesScheduled = 0
        capRetriesScheduled = 0
        awaitingBackoff = false
    }
}
