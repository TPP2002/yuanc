package com.yuanc.client.core.state

import com.yuanc.client.core.session.AuthResult
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ConnectionStateMachineTests {
    private fun ConnectionStateMachine.send(kind: ConnectionEventKind, auth: AuthResult? = null) = handle(ConnectionEvent(kind, auth))
    private fun connected(): ConnectionStateMachine = ConnectionStateMachine().apply {
        send(ConnectionEventKind.UserConnect)
        assertEquals(listOf(EffectKind.ApplyKillSwitch, EffectKind.StartTunnel), send(ConnectionEventKind.SessionOk).effects.map { it.kind })
        send(ConnectionEventKind.TunnelUp)
    }
    @Test fun sessionRequiredAndUserDisconnectRemovesProtection() {
        val m = ConnectionStateMachine()
        assertTrue(m.send(ConnectionEventKind.SessionOk).effects.isEmpty())
        assertEquals(ConnectionState.Connecting, m.send(ConnectionEventKind.UserConnect).state)
        assertTrue(m.send(ConnectionEventKind.TunnelUp).effects.isEmpty())
        m.send(ConnectionEventKind.SessionOk)
        assertEquals(ConnectionState.Connected, m.send(ConnectionEventKind.TunnelUp).state)
        assertTrue(m.killSwitchRequired)
        val result = m.send(ConnectionEventKind.UserDisconnect)
        assertEquals(ConnectionState.Disconnected, result.state)
        assertTrue(result.effects.any { it.kind == EffectKind.RemoveKillSwitch })
        assertFalse(m.killSwitchRequired)
    }
    @Test fun sixCapRetriesThenManual() {
        val m = connected()
        listOf(2, 4, 8, 16, 32, 60, 60, 60, 60, 60, 60).forEach {
            val t = m.send(ConnectionEventKind.TunnelDown)
            assertEquals(ConnectionState.Reconnecting, t.state)
            assertEquals(it * 1000L, t.effects.single { e -> e.kind == EffectKind.ScheduleBackoff }.delayMs)
            assertFalse(t.effects.any { e -> e.kind == EffectKind.RemoveKillSwitch })
            assertTrue(m.send(ConnectionEventKind.TunnelDown).effects.isEmpty())
            assertEquals(EffectKind.StartTunnel, m.send(ConnectionEventKind.BackoffElapsed).effects.single().kind)
        }
        val last = m.send(ConnectionEventKind.TunnelDown)
        assertEquals(ConnectionState.NeedsManual, last.state)
        assertEquals(MessageKey.RetriesExhausted, last.effects.last().message)
        assertTrue(m.killSwitchRequired)
        assertTrue(m.send(ConnectionEventKind.BackoffElapsed).effects.isEmpty())
        assertEquals(ConnectionState.Connecting, m.send(ConnectionEventKind.UserConnect).state)
    }
    @Test fun successResetsBackoffAndExpiryKeepsProtection() {
        val m = connected()
        m.send(ConnectionEventKind.TunnelDown)
        m.send(ConnectionEventKind.BackoffElapsed)
        assertEquals(ConnectionState.Connected, m.send(ConnectionEventKind.TunnelUp).state)
        assertEquals(2000L, m.send(ConnectionEventKind.TunnelDown).effects.last().delayMs)
        val t = m.send(ConnectionEventKind.SessionExpired)
        assertEquals(ConnectionState.NeedsLogin, t.state)
        assertEquals(listOf(EffectKind.StopTunnel, EffectKind.ShowMessage), t.effects.map { it.kind })
        assertEquals(MessageKey.LoginExpired, t.effects.last().message)
        assertTrue(m.send(ConnectionEventKind.TunnelUp).effects.isEmpty())
        assertTrue(m.killSwitchRequired)
    }
    @Test fun rejectionStatesAndMessages() {
        val cases = mapOf(
            AuthResult.InvalidToken to MessageKey.CredentialsUnusable, AuthResult.Expired to MessageKey.CredentialsUnusable,
            AuthResult.InviteNotFound to MessageKey.CredentialsUnusable, AuthResult.Disabled to MessageKey.AccountDisabled,
            AuthResult.DeviceLimit to MessageKey.DeviceLimit, AuthResult.Revoked to MessageKey.DeviceRevoked,
            AuthResult.InvalidParameters to MessageKey.InvalidParameters, AuthResult.UnexpectedResponse to MessageKey.ServerError,
            AuthResult.Network to null, AuthResult.RateLimited to null,
        )
        cases.forEach { (reason, key) ->
            val m = connected()
            val t = m.send(ConnectionEventKind.AuthRejected, reason)
            val state = when (reason) {
                AuthResult.InvalidToken, AuthResult.Expired, AuthResult.InviteNotFound -> ConnectionState.NeedsLogin
                AuthResult.Network, AuthResult.RateLimited -> ConnectionState.Reconnecting
                else -> ConnectionState.NeedsManual
            }
            assertEquals(state, t.state)
            assertFalse(t.effects.any { it.kind == EffectKind.RemoveKillSwitch })
            if (key != null) assertEquals(key, t.effects.last().message)
            else assertEquals(listOf(ConnectionEffect(EffectKind.ShowMessage, message = MessageKey.ReverifyingLogin)), m.send(ConnectionEventKind.BackoffElapsed).effects)
        }
    }
    @Test fun nonDisconnectEventsKeepProtection() {
        listOf(ConnectionEventKind.TunnelDown, ConnectionEventKind.SessionExpired, ConnectionEventKind.OperationFailed,
            ConnectionEventKind.BackoffElapsed, ConnectionEventKind.SessionOk, ConnectionEventKind.UserConnect, ConnectionEventKind.TunnelUp).forEach {
            assertFalse(connected().send(it).effects.any { e -> e.kind == EffectKind.RemoveKillSwitch })
        }
    }
    @Test fun abandonStopsOnlyAndResets() {
        val connecting = ConnectionStateMachine().apply { send(ConnectionEventKind.UserConnect) }
        val backoff = connected().apply { send(ConnectionEventKind.TunnelDown) }
        val manual = ConnectionStateMachine().apply { send(ConnectionEventKind.UserConnect); send(ConnectionEventKind.OperationFailed) }
        listOf(connecting, backoff, manual).forEach {
            val t = it.send(ConnectionEventKind.AttemptAbandoned)
            assertEquals(ConnectionState.Disconnected, t.state)
            assertFalse(it.hasSession)
            assertFalse(it.killSwitchRequired)
            assertEquals(listOf(ConnectionEffect(EffectKind.StopTunnel)), t.effects)
            assertEquals(ConnectionState.Connecting, it.send(ConnectionEventKind.UserConnect).state)
            assertEquals(listOf(EffectKind.ApplyKillSwitch, EffectKind.StartTunnel), it.send(ConnectionEventKind.SessionOk).effects.map { e -> e.kind })
            it.send(ConnectionEventKind.TunnelUp)
            assertEquals(2000L, it.send(ConnectionEventKind.TunnelDown).effects.last().delayMs)
        }
    }
    @Test fun operationFailureKeepsTun() {
        val m = ConnectionStateMachine().apply { send(ConnectionEventKind.UserConnect) }
        val t = m.send(ConnectionEventKind.OperationFailed)
        assertEquals(ConnectionState.NeedsManual, t.state)
        assertEquals(listOf(ConnectionEffect(EffectKind.StopTunnel), ConnectionEffect(EffectKind.ShowMessage, message = MessageKey.OperationFailed)), t.effects)
    }
    @Test fun staleCompletionsIgnored() {
        val m = ConnectionStateMachine()
        listOf(ConnectionEventKind.SessionOk, ConnectionEventKind.TunnelUp, ConnectionEventKind.TunnelDown, ConnectionEventKind.BackoffElapsed).forEach {
            val t = m.send(it)
            assertEquals(ConnectionState.Disconnected, t.state)
            assertTrue(t.effects.isEmpty())
        }
    }
    @Test fun verifyingAndInvalidRejections() {
        val m = ConnectionStateMachine()
        assertEquals(MessageKey.VerifyingLogin, m.send(ConnectionEventKind.UserConnect).effects.single().message)
        listOf(null, AuthResult.Ok).forEach {
            assertEquals("鉴权拒绝事件必须携带失败结果。", assertThrows(IllegalArgumentException::class.java) { m.send(ConnectionEventKind.AuthRejected, it) }.message)
        }
    }
}
