package com.yuanc.client.core.exit

import com.yuanc.client.core.net.Ipv4
import java.net.Inet6Address
import java.net.InetAddress

data class ExitProbeResult(val address: String, val country: String?)
object ExitTrace {
    fun parse(body: String): ExitProbeResult? {
        var address: String? = null
        var country: String? = null
        body.lineSequence().forEach { line ->
            if (line.startsWith("ip=")) {
                val value = line.substring(3)
                val ipv6 = ':' in value && Regex("[0-9a-fA-F:.]+").matches(value) &&
                    try { InetAddress.getByName(value) is Inet6Address } catch (_: Exception) { false }
                address = value.takeIf { Ipv4.isCanonical(it) || ipv6 }
            } else if (line.startsWith("loc=")) country = line.substring(4).takeIf { Regex("[A-Z]{2}").matches(it) }
        }
        return address?.let { ExitProbeResult(it, country) }
    }
}
