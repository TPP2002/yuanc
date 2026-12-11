package com.yuanc.client.ui

import android.content.Intent
import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.exit.ExitTexts
import com.yuanc.client.core.pairing.PairingFile
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.tunnel.TunnelTexts
import com.yuanc.client.core.ui.Busy
import com.yuanc.client.core.ui.PairingStatus

object PreviewIntent {
    private fun protection(value: String?): ProtectionReading? = when (value) {
        "on" -> ProtectionReading(true, true, "2026-12-11T00:00:00Z")
        "off" -> ProtectionReading(false, false, "2026-12-11T00:00:00Z")
        "partial" -> ProtectionReading(true, false, "2026-12-11T00:00:00Z")
        else -> null
    }
    fun read(intent: Intent?): PreviewState? {
        val state = ConnectionState.entries.firstOrNull { it.name == intent?.getStringExtra("yc.preview.state") } ?: return null
        val exit = ExitStatus.entries.firstOrNull { it.name == intent?.getStringExtra("yc.preview.exit") } ?: ExitStatus.Unchecked
        val ip = intent?.getStringExtra("yc.preview.ip")
        val exported = intent?.getStringExtra("yc.preview.exported")
        val hint = when (intent?.getStringExtra("yc.preview.hint")) {
            "mismatch" -> ExitTexts.MISMATCH
            "unverifiable" -> ExitTexts.PAIRING_UNVERIFIABLE
            else -> null
        }
        val messageKey = intent?.getStringExtra("yc.preview.message")
        val message = when (messageKey) {
            "start_failed" -> TunnelTexts.START_FAILED
            "interrupted" -> TunnelTexts.INTERRUPTED
            "revoked" -> TunnelTexts.REVOKED
            "vpn_taken" -> TunnelTexts.VPN_TAKEN
            "no_pairing" -> TunnelTexts.NO_PAIRING
            "recovering" -> TunnelTexts.RECOVERING
            "abandoned" -> TunnelTexts.ABANDONED
            "retries" -> TunnelTexts.RETRIES_EXHAUSTED
            "gave_up" -> TunnelTexts.RECOVERY_GAVE_UP
            else -> null
        }
        val pairing = when (intent?.getStringExtra("yc.preview.pairing")) {
            "none" -> PairingStatus.None
            "unreadable" -> PairingStatus.Unreadable
            "legacy" -> PairingStatus.Ready(null, exported, PairingFile.LEGACY_V2_WARNING)
            else -> PairingStatus.Ready(null, exported, null)
        }
        val tab = when (intent?.getStringExtra("yc.preview.tab")) {
            "scope" -> Tab.Scope
            "account" -> Tab.Account
            "update" -> Tab.Update
            else -> Tab.Connect
        }
        val page = intent?.getStringExtra("yc.preview.page")
        val stack = if (tab == Tab.Update) when (page) {
            "about" -> listOf(Page.About)
            "licenses" -> listOf(Page.About, Page.Licenses)
            "gpl" -> listOf(Page.About, Page.Licenses, Page.Gpl)
            "apache" -> listOf(Page.About, Page.Licenses, Page.Apache)
            else -> emptyList()
        } else emptyList()
        val busy = when (intent?.getStringExtra("yc.preview.busy")) {
            "connecting" -> Busy.Connecting
            "disconnecting" -> Busy.Disconnecting
            "importing" -> Busy.Importing
            else -> Busy.None
        }
        val dialog = tab == Tab.Account && intent?.getStringExtra("yc.preview.dialog") == "clear"
        val guarding = intent?.getStringExtra("yc.preview.guarding") == "1"
        val reading = protection(intent?.getStringExtra("yc.preview.protection"))
        return PreviewState(TunnelSnapshot(state, exit, hint, message, ip, guarding, reading), pairing, busy, if (messageKey == "vpn_denied") TunnelTexts.VPN_DENIED else null, tab, stack, dialog,
            last = protection(intent?.getStringExtra("yc.preview.last")),
            guide = intent?.getStringExtra("yc.preview.guide") == "1",
            batteryIgnored = intent?.getStringExtra("yc.preview.battery") == "on",
            disconnectDialog = tab == Tab.Connect && intent?.getStringExtra("yc.preview.dialog") == "disconnect")
    }
}
