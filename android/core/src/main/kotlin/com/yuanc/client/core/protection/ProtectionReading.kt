package com.yuanc.client.core.protection

import kotlinx.serialization.Serializable

@Serializable
data class ProtectionReading(val alwaysOn: Boolean, val lockdown: Boolean, val readAt: String) {
    val isProtected: Boolean get() = alwaysOn && lockdown
}
