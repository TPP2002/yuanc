package com.yuanc.client.core.tunnel

import com.yuanc.client.core.protection.ProtectionReading
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class TunnelSnapshotProtectionTests {
    @Test fun roundTrip() {
        val s = TunnelSnapshot(guarding = true, protection = ProtectionReading(true, false, "2026-12-11T00:00:00Z"))
        assertEquals(s, TunnelSnapshot.decode(s.encode()))
    }
    @Test fun oldJsonDefaults() {
        val s = TunnelSnapshot.decode("""{"state":"Connected","exit":"Unchecked","hint":null,"message":null,"exitIp":null}""")
        assertFalse(s.guarding)
        assertNull(s.protection)
    }
    @Test fun encodesNewKeysEvenWhenDefault() {
        val json = TunnelSnapshot().encode()
        assertTrue(json.contains("\"guarding\""))
        assertTrue(json.contains("\"protection\""))
    }
}
