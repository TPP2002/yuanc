package com.yuanc.client.core.tunnel

class TunSlot<T : AutoCloseable> {
    var current: T? = null
        @Synchronized get
        private set
    var reuseCount: Int = 0
        @Synchronized get
        private set
    private var fingerprint: String? = null

    @Synchronized
    fun acquire(fingerprint: String, open: () -> T): T {
        val old = current
        if (old != null && this.fingerprint == fingerprint) {
            reuseCount++
            return old
        }
        val next = open()
        try {
            old?.close()
        } catch (_: Exception) {
        }
        current = next
        this.fingerprint = fingerprint
        return next
    }

    @Synchronized
    fun release() {
        try {
            current?.close()
        } catch (_: Exception) {
        }
        current = null
        fingerprint = null
    }
}
