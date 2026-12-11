package com.yuanc.client.core.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class TunAddressPlanTests {
    @Test fun singleSubnetAddress() {
        val plan = TunAddressPlan.plan(listOf("172.19.0.1" to 30), emptyList())
        assertEquals(listOf("172.19.0.1" to 32), plan.addresses)
        assertEquals(listOf("172.19.0.0" to 30), plan.routes)
    }

    @Test fun hostAddressKeptAsIs() {
        val plan = TunAddressPlan.plan(listOf("172.19.0.1" to 32), emptyList())
        assertEquals(listOf("172.19.0.1" to 32), plan.addresses)
        assertEquals(emptyList<Pair<String, Int>>(), plan.routes)
    }

    @Test fun routesUseNetworkAddress() {
        val plan = TunAddressPlan.plan(
            listOf(
                "10.1.2.3" to 24,
                "172.19.0.2" to 30,
                "203.0.113.9" to 0,
            ),
            emptyList(),
        )
        assertEquals(
            listOf(
                "10.1.2.0" to 24,
                "172.19.0.0" to 30,
                "0.0.0.0" to 0,
            ),
            plan.routes,
        )
    }

    @Test fun ipv6PassedThroughAfterIpv4() {
        val plan = TunAddressPlan.plan(listOf("172.19.0.1" to 30), listOf("fd00::1" to 126))
        assertEquals(listOf("172.19.0.1" to 32, "fd00::1" to 126), plan.addresses)
        assertEquals(listOf("172.19.0.0" to 30), plan.routes)
    }

    @Test fun sameSubnetRoutesOnce() {
        val plan = TunAddressPlan.plan(listOf("172.19.0.1" to 30, "172.19.0.2" to 30), emptyList())
        assertEquals(listOf("172.19.0.0" to 30), plan.routes)
    }

    @Test fun duplicateRoutesDistinct() {
        val plan = TunAddressPlan.plan(listOf("10.1.2.3" to 24, "10.1.2.7" to 24), emptyList())
        assertEquals(listOf("10.1.2.0" to 24), plan.routes)
    }

    @Test fun badAddressThrows() {
        listOf("172.19.0", "172.19.0.256", "a.b.c.d", "01.2.3.4").forEach { address ->
            assertThrows(IllegalArgumentException::class.java) { TunAddressPlan.plan(listOf(address to 24), emptyList()) }
        }
    }

    @Test fun badPrefixLengthThrows() {
        listOf(33, -1).forEach { length ->
            assertThrows(IllegalArgumentException::class.java) { TunAddressPlan.plan(listOf("172.19.0.1" to length), emptyList()) }
        }
    }

    @Test fun emptyInputGivesEmptyPlan() {
        val plan = TunAddressPlan.plan(emptyList(), emptyList())
        assertEquals(emptyList<Pair<String, Int>>(), plan.addresses)
        assertEquals(emptyList<Pair<String, Int>>(), plan.routes)
    }
}
