package com.yuanc.client.core.tunnel

import java.io.File
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class RecoveryLedgerTests {
    @TempDir lateinit var directory: File
    private var time = 1_000_000L
    private fun ledger() = RecoveryLedger(directory) { time }
    @Test fun sixRecords() { val l = ledger(); (1..6).forEach { assertEquals(it, l.record()) } }
    @Test fun expiresOldRecordsButKeepsBoundary() {
        val l = ledger()
        l.record()
        time += RecoveryLedger.WINDOW_MS
        assertEquals(2, l.record())
        time++
        assertEquals(2, l.record())
    }
    @Test fun clearResets() { val l = ledger(); repeat(5) { l.record() }; l.clear(); assertEquals(1, ledger().record()) }
    @Test fun newInstanceReadsDisk() { ledger().record(); assertEquals(2, ledger().record()) }
    @Test fun corruptIsEmpty() { File(directory, "recovery.json").writeText("{"); assertEquals(1, ledger().record()) }
    @Test fun failedWriteKeepsMemoryCount() {
        val file = File(directory, "file").apply { writeText("x") }
        val l = RecoveryLedger(file) { time }
        assertEquals(1, l.record())
        assertEquals(2, l.record())
    }
}
