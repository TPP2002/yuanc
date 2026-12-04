package com.yuanc.client.core.ui

import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException

data class PairingLabel(val primary: String, val secondary: String?)
object ExportTime {
    private val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
    fun format(raw: String?, zone: ZoneId): String? {
        if (raw.isNullOrBlank()) return null
        return try {
            OffsetDateTime.parse(raw).atZoneSameInstant(zone).format(formatter)
        } catch (_: DateTimeParseException) {
            raw
        }
    }
    fun pairingLabel(deviceName: String?, exportedAt: String?, zone: ZoneId): PairingLabel {
        val name = deviceName?.takeUnless { it.isBlank() }
        val time = format(exportedAt, zone)?.plus(ViewTexts.EXPORTED)
        return PairingLabel(name ?: time ?: ViewTexts.NO_EXPORT_TIME, if (name != null) time else null)
    }
}
