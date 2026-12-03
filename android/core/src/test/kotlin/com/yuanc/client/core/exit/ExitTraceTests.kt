package com.yuanc.client.core.exit

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ExitTraceTests {
    @Test fun normal() {
        assertEquals(ExitProbeResult("1.2.3.4", "AU"), ExitTrace.parse("ip=1.2.3.4\r\nloc=AU\r\n"))
    }
    @Test fun badCountry() {
        assertNull(ExitTrace.parse("ip=1.2.3.4\nloc=au")!!.country)
    }
    @Test fun noIp() {
        assertNull(ExitTrace.parse("loc=AU"))
    }
    @Test fun shortIp() {
        assertNull(ExitTrace.parse("ip=1.2.3"))
    }
    @Test fun leadingZero() {
        assertNull(ExitTrace.parse("ip=01.2.3.4"))
    }
    @Test fun laterBad() {
        assertNull(ExitTrace.parse("ip=1.2.3.4\nip=bad"))
    }
    @Test fun ipv6() {
        assertEquals("2001:db8::1", ExitTrace.parse("ip=2001:db8::1")!!.address)
    }
}
