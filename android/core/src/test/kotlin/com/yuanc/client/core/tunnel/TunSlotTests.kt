package com.yuanc.client.core.tunnel

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class TunSlotTests {
    private class Handle(private val closeAction: () -> Unit = {}) : AutoCloseable {
        var closed = 0
        override fun close() {
            closed++
            closeAction()
        }
    }

    @Test fun firstAcquire() {
        val slot = TunSlot<Handle>()
        var opens = 0
        val handle = slot.acquire("a") {
            opens++
            Handle()
        }
        assertEquals(1, opens)
        assertSame(handle, slot.current)
    }

    @Test fun reuse() {
        val slot = TunSlot<Handle>()
        val handle = slot.acquire("a") { Handle() }
        assertSame(handle, slot.acquire("a") { fail("opened again") })
        assertEquals(1, slot.reuseCount)
        assertEquals(0, handle.closed)
    }

    @Test fun replacementOrder() {
        val events = mutableListOf<String>()
        val slot = TunSlot<Handle>()
        slot.acquire("a") { Handle { events.add("close") } }
        val next = slot.acquire("b") {
            events.add("open")
            Handle()
        }
        assertEquals(listOf("open", "close"), events)
        assertSame(next, slot.current)
    }

    @Test fun failedOpenKeepsOld() {
        val slot = TunSlot<Handle>()
        val old = slot.acquire("a") { Handle() }
        val failure = IllegalStateException("failed")
        assertSame(failure, assertThrows(IllegalStateException::class.java) { slot.acquire("b") { throw failure } })
        assertSame(old, slot.current)
        assertEquals(0, old.closed)
    }

    @Test fun releaseCloses() {
        val slot = TunSlot<Handle>()
        val handle = slot.acquire("a") { Handle() }
        slot.release()
        assertEquals(1, handle.closed)
        assertNull(slot.current)
    }

    @Test fun releaseIsIdempotent() {
        val slot = TunSlot<Handle>()
        val handle = slot.acquire("a") { Handle() }
        slot.release()
        slot.release()
        assertEquals(1, handle.closed)
    }

    @Test fun acquireAfterReleaseOpensAgain() {
        val slot = TunSlot<Handle>()
        val old = slot.acquire("a") { Handle() }
        slot.release()
        assertNotSame(old, slot.acquire("a") { Handle() })
    }

    @Test fun closeExceptionsAreIgnored() {
        val slot = TunSlot<Handle>()
        slot.acquire("a") { Handle { error("close") } }
        val next = slot.acquire("b") { Handle { error("close") } }
        assertSame(next, slot.current)
        assertDoesNotThrow { slot.release() }
        assertNull(slot.current)
    }
}
