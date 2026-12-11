package com.yuanc.client.core.storage

import com.yuanc.client.core.pairing.PairingFile

class PairingLockedException : IllegalStateException("连接中不能更换或清除配对文件，请先断开。")
class PairingEditor(private val store: PairingStore, private val locked: () -> Boolean) {
    fun save(pairing: PairingFile) {
        if (locked()) throw PairingLockedException()
        store.save(pairing)
    }
    fun clear() {
        if (locked()) throw PairingLockedException()
        store.clear()
    }
}
