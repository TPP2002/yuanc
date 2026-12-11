package com.yuanc.client.core.storage

import java.io.File
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class ConnectIntentStoreTests {
    @TempDir lateinit var directory: File
    @Test fun absent() { assertFalse(ConnectIntentStore(directory).wanted) }
    @Test fun persistsAcrossInstances() {
        ConnectIntentStore(directory).set(true)
        assertTrue(ConnectIntentStore(directory).wanted)
        assertEquals(listOf("wanted"), directory.list()!!.toList())
    }
    @Test fun clears() {
        val store = ConnectIntentStore(directory)
        store.set(true)
        store.set(false)
        assertFalse(store.wanted)
    }
    @Test fun fileInsteadOfDirectory() {
        val file = File(directory, "file").apply { writeText("x") }
        val store = ConnectIntentStore(file)
        assertDoesNotThrow { store.set(true); store.set(false) }
        assertFalse(store.wanted)
    }
}
