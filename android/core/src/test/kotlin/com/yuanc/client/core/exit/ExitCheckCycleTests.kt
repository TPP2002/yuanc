package com.yuanc.client.core.exit

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ExitCheckCycleTests {
    private val cycle = ExitCheckCycle("1.2.3.4", "提示")
    private fun failureRound() {
        repeat(5) {
            cycle.probeStarting()
            cycle.onResult(null)
        }
    }
    @Test fun start() {
        assertEquals(3000L, cycle.start())
        assertEquals(ExitStatus.Checking, cycle.status)
        assertEquals(1, cycle.attempt)
    }
    @Test fun match() {
        cycle.start()
        assertEquals(300000L, cycle.onResult(ExitProbeResult("1.2.3.4", null)))
        assertEquals(ExitStatus.Verified, cycle.status)
    }
    @Test fun mismatch() {
        cycle.start()
        assertEquals(300000L, cycle.onResult(ExitProbeResult("1.2.3.5", null)))
        assertEquals(ExitTexts.MISMATCH, cycle.hint)
        assertEquals(ExitStatus.Mismatch, cycle.status)
    }
    @Test fun retries() {
        cycle.start()
        repeat(4) {
            assertEquals(5000L, cycle.onResult(null))
            assertEquals(it + 2, cycle.attempt)
        }
    }
    @Test fun fifth() {
        cycle.start()
        repeat(4) { cycle.onResult(null) }
        assertEquals(60000L, cycle.onResult(null))
        assertEquals(ExitStatus.Unverifiable, cycle.status)
        assertEquals("提示", cycle.hint)
    }
    @Test fun rounds() {
        cycle.start()
        failureRound()
        failureRound()
        assertEquals(2, cycle.unverifiableRounds)
    }
    @Test fun recover() {
        cycle.start()
        failureRound()
        assertEquals(300000L, cycle.onResult(ExitProbeResult("1.2.3.4", null)))
        assertEquals(ExitStatus.Verified, cycle.status)
        assertNull(cycle.hint)
        assertEquals(0, cycle.unverifiableRounds)
    }
    @Test fun stopped() {
        cycle.start()
        cycle.stop()
        assertThrows(IllegalStateException::class.java) { cycle.onResult(null) }
        assertThrows(IllegalStateException::class.java) { cycle.probeStarting() }
    }
    @Test fun addressTracksResultsAndRetries() {
        cycle.start()
        cycle.onResult(ExitProbeResult("1.2.3.4", null))
        assertEquals("1.2.3.4", cycle.address)
        cycle.onResult(null)
        assertEquals("1.2.3.4", cycle.address)
        cycle.onResult(ExitProbeResult("1.2.3.5", null))
        assertEquals("1.2.3.5", cycle.address)
    }
    @Test fun addressClearsOnFailureStartAndStop() {
        cycle.start()
        cycle.onResult(ExitProbeResult("1.2.3.4", null))
        failureRound()
        assertNull(cycle.address)
        cycle.onResult(ExitProbeResult("1.2.3.4", null))
        cycle.start()
        assertNull(cycle.address)
        cycle.onResult(ExitProbeResult("1.2.3.4", null))
        cycle.stop()
        assertNull(cycle.address)
    }
}
