package com.yuanc.client.ui

import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.ui.Busy
import com.yuanc.client.core.ui.PairingStatus

data class PreviewState(val snapshot: TunnelSnapshot, val pairing: PairingStatus, val busy: Busy, val local: String?, val tab: Tab, val stack: List<Page>, val clearDialog: Boolean, val last: ProtectionReading? = null, val guide: Boolean = false, val batteryIgnored: Boolean = false, val disconnectDialog: Boolean = false)
