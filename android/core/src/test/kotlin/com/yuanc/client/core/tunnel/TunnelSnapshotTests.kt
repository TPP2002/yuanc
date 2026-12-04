package com.yuanc.client.core.tunnel

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.state.ConnectionState
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class TunnelSnapshotTests {
    @Test fun defaults() {
        val snapshot = TunnelSnapshot()
        assertEquals(ConnectionState.Disconnected, snapshot.state)
        assertEquals(ExitStatus.Unchecked, snapshot.exit)
        assertNull(snapshot.hint)
        assertNull(snapshot.message)
    }

    @Test fun roundTrip() {
        val snapshot = TunnelSnapshot(ConnectionState.Connected, ExitStatus.Verified, "提示", "消息")
        assertEquals(snapshot, TunnelSnapshot.decode(snapshot.encode()))
    }

    @Test fun nullFieldsAreEncoded() {
        val snapshot = TunnelSnapshot()
        val text = snapshot.encode()
        listOf("state", "exit", "hint", "message", "exitIp").forEach { assertTrue(text.contains("\"$it\"")) }
        assertEquals(snapshot, TunnelSnapshot.decode(text))
    }

    @Test fun exitIpRoundTrip() {
        val snapshot = TunnelSnapshot(exitIp = "203.0.113.4")
        val text = snapshot.encode()
        assertTrue(text.contains("\"exitIp\""))
        assertEquals(snapshot, TunnelSnapshot.decode(text))
    }

    @Test fun invalidInputThrows() {
        listOf("{", "{\"state\":\"unknown\"}", "{\"extra\":1}").forEach { text ->
            assertThrows(IllegalArgumentException::class.java) { TunnelSnapshot.decode(text) }
        }
    }
}
