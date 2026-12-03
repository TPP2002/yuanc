package com.yuanc.client.core.net

object Ipv4 {
    fun isCanonical(value: String): Boolean {
        val parts = value.split('.')
        return parts.size == 4 && parts.all {
            Regex("(?:0|[1-9][0-9]{0,2})").matches(it) && (it.toIntOrNull() ?: 256) <= 255
        }
    }
}
