package com.yuanc.client.core.tunnel

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.state.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class TunnelTextsProtectionTests {
    private val off = ProtectionReading(false, false, "2026-12-11T00:00:00Z")
    @Test fun unprotectedNotification() {
        ExitStatus.entries.filter { it != ExitStatus.Mismatch }.forEach {
            assertEquals(TunnelTexts.CONNECTED_UNPROTECTED, TunnelTexts.notificationText(TunnelSnapshot(ConnectionState.Connected, it, protection = off)))
        }
    }
    @Test fun mismatchWins() {
        assertEquals(TunnelTexts.CONNECTED_MISMATCH, TunnelTexts.notificationText(TunnelSnapshot(ConnectionState.Connected, ExitStatus.Mismatch, protection = off)))
    }
    @Test fun manualGuardingAndOrdinaryManual() {
        assertEquals(TunnelTexts.MANUAL_GUARDING, TunnelTexts.notificationText(TunnelSnapshot(state = ConnectionState.NeedsManual, guarding = true)))
        assertEquals("需人工处理", TunnelTexts.notificationText(TunnelSnapshot(state = ConnectionState.NeedsManual)))
        assertEquals(TunnelTexts.CONNECTED_VERIFIED, TunnelTexts.notificationText(TunnelSnapshot(ConnectionState.Connected, ExitStatus.Verified, protection = off.copy(alwaysOn = true, lockdown = true))))
    }
    @Test fun allMessageKeys() {
        val expected = mapOf(
            MessageKey.VerifyingLogin to null, MessageKey.ReverifyingLogin to null,
            MessageKey.OperationFailed to TunnelTexts.START_FAILED, MessageKey.LoginExpired to TunnelTexts.LOGIN_EXPIRED,
            MessageKey.CredentialsUnusable to TunnelTexts.CREDENTIALS_UNUSABLE, MessageKey.RetriesExhausted to TunnelTexts.RETRIES_EXHAUSTED,
            MessageKey.AccountDisabled to TunnelTexts.ACCOUNT_DISABLED, MessageKey.DeviceLimit to TunnelTexts.DEVICE_LIMIT,
            MessageKey.DeviceRevoked to TunnelTexts.DEVICE_REVOKED, MessageKey.InvalidParameters to TunnelTexts.INVALID_PARAMETERS,
            MessageKey.ServerError to TunnelTexts.SERVER_ERROR,
        )
        assertEquals(MessageKey.entries.toSet(), expected.keys)
        expected.forEach { (key, text) -> assertEquals(text, TunnelTexts.messageText(key)) }
    }
}
