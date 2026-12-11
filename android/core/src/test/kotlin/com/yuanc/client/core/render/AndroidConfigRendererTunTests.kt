package com.yuanc.client.core.render

import com.yuanc.client.core.testPairing
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AndroidConfigRendererTunTests {
    private fun tunInbound() = AndroidConfigRenderer.render(testPairing().node)
        .getValue("inbounds").jsonArray
        .map { it.jsonObject }
        .first { it.getValue("type").jsonPrimitive.content == "tun" }

    @Test fun tunAddressOnlyIpv4() {
        val address = tunInbound().getValue("address").jsonArray.map { it.jsonPrimitive.content }
        assertEquals(listOf("172.19.0.1/30"), address)
        assertTrue(address.none { it.contains(":") })
    }

    @Test fun tunStackAndRouteFlags() {
        val tun = tunInbound()
        assertEquals("system", tun.getValue("stack").jsonPrimitive.content)
        assertEquals(true, tun.getValue("auto_route").jsonPrimitive.boolean)
        assertEquals(true, tun.getValue("strict_route").jsonPrimitive.boolean)
    }

    @Test fun ipv6RejectRuleAndDnsStrategyKept() {
        val config = AndroidConfigRenderer.render(testPairing().node)
        val reject = config.getValue("route").jsonObject.getValue("rules").jsonArray
            .map { it.jsonObject }
            .first { it.containsKey("ip_version") }
        assertEquals(6, reject.getValue("ip_version").jsonPrimitive.int)
        assertEquals("reject", reject.getValue("action").jsonPrimitive.content)
        assertEquals("ipv4_only", config.getValue("dns").jsonObject.getValue("strategy").jsonPrimitive.content)
    }
}
