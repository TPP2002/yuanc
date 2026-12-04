package com.yuanc.client.core.session

import com.yuanc.client.core.logging.RedactingLog
import com.yuanc.client.core.pairing.PairingFile
import com.yuanc.client.core.testPairing
import java.time.Instant
import kotlinx.coroutines.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PairingSessionSourceTests {
    @Test fun sessionAndSecrets() {
        runBlocking {
            val pairing = testPairing()
            var output = ""
            val source = PairingSessionSource(pairing, RedactingLog { output = it })
            val session = source.getSession().value!!
            assertEquals("", session.sessionToken)
            assertEquals(Instant.MAX, session.sessionExpiresAt)
            assertEquals(Instant.MAX, session.accountExpiresAt)
            assertSame(pairing.node, session.node)
            val log = RedactingLog { output = it }
            PairingSessionSource(pairing, log)
            val secrets = listOf(pairing.node.uuid, pairing.node.hy2Password, pairing.node.hy2ObfsPassword)
            log.write(secrets.joinToString(" "))
            secrets.forEach { assertFalse(output.contains(it)) }
            val job = Job()
            job.cancel()
            assertThrows(CancellationException::class.java) { runBlocking(job) { source.getSession() } }
        }
    }
    @Test fun mode() {
        assertEquals("自用模式", PairingSessionSource(testPairing()).mode)
    }
    @Test fun emptyObfs() {
        val original = testPairing()
        val pairing = PairingFile(original.rawJson, original.node.copy(hy2ObfsPassword = ""), original.deviceName, original.exportedAt, null)
        var output = ""
        val log = RedactingLog { output = it }
        PairingSessionSource(pairing, log)
        log.write("${pairing.node.uuid} ${pairing.node.hy2Password}")
        assertEquals("[已隐藏] [已隐藏]", output)
    }
}
