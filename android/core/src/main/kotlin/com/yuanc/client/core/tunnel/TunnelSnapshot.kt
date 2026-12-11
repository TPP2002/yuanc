package com.yuanc.client.core.tunnel

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.state.ConnectionState
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

@Serializable
data class TunnelSnapshot(
    val state: ConnectionState = ConnectionState.Disconnected,
    val exit: ExitStatus = ExitStatus.Unchecked,
    val hint: String? = null,
    val message: String? = null,
    val exitIp: String? = null,
    val guarding: Boolean = false,
    val protection: ProtectionReading? = null,
) {
    fun encode(): String = json.encodeToString(this)

    companion object {
        private val json = Json { encodeDefaults = true }
        fun decode(text: String): TunnelSnapshot = json.decodeFromString(text)
    }
}
