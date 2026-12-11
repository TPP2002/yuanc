package com.yuanc.client.ui

import com.yuanc.client.core.protection.ProtectionReading

data class ProtectionUi(val last: ProtectionReading?, val guide: Boolean, val batteryIgnored: Boolean, val disconnectDialog: Boolean)
enum class ProtectionAction { OpenVpnSettings, OpenBatterySettings, OpenAppDetails, GuideDone, ConfirmDisconnect, CancelDisconnect }
