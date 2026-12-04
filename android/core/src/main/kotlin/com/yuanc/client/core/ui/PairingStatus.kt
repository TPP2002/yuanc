package com.yuanc.client.core.ui

import com.yuanc.client.core.pairing.PairingFile

sealed interface PairingStatus {
    data object None : PairingStatus
    data object Unreadable : PairingStatus
    data class Ready(val deviceName: String?, val exportedAt: String?, val warning: String?) : PairingStatus
    companion object {
        fun of(file: PairingFile): Ready = Ready(file.deviceName, file.exportedAt, file.warning)
    }
}
