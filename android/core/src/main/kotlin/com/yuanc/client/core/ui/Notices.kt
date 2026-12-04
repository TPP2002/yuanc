package com.yuanc.client.core.ui

import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

@Serializable
data class NoticeEntry(val name: String, val version: String?, val license: String, val notices: List<String>, val groups: List<String>)
@Serializable
data class LicenseRef(val id: String, val title: String, val short: String, val file: String)
@Serializable
data class Notices(val entries: List<NoticeEntry>, val licenses: List<LicenseRef>) {
    companion object {
        fun parse(text: String): Notices = Json.decodeFromString(text)
    }
}
