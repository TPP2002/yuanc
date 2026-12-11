package com.yuanc.client.core.protection

import java.io.File
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class ProtectionStoreTests {
    @TempDir lateinit var directory: File
    private val on = ProtectionReading(true, true, "2026-12-11T00:00:00Z")
    @Test fun absent() { assertNull(ProtectionStore(directory).load()) }
    @Test fun roundTrip() {
        ProtectionStore(directory).save(on)
        assertEquals(on, ProtectionStore(directory).load())
        assertTrue(on.isProtected)
        assertFalse(on.copy(lockdown = false).isProtected)
        assertFalse(on.copy(alwaysOn = false).isProtected)
    }
    @Test fun replace() {
        val store = ProtectionStore(directory)
        store.save(on)
        val next = on.copy(alwaysOn = false)
        store.save(next)
        assertEquals(next, store.load())
        assertEquals(listOf("last.json"), directory.list()!!.toList())
    }
    @Test fun corrupt() { File(directory, "last.json").writeText("{"); assertNull(ProtectionStore(directory).load()) }
    @Test fun fileInsteadOfDirectory() {
        val file = File(directory, "file").apply { writeText("x") }
        assertDoesNotThrow { ProtectionStore(file).save(on) }
        assertNull(ProtectionStore(file).load())
    }
}
