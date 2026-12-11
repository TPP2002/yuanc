package com.yuanc.client.core.storage

import com.yuanc.client.core.testPairing
import com.yuanc.client.core.ui.ConnectionView
import com.yuanc.client.core.ui.PairingStatus
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class PairingEditorTests {
    @TempDir lateinit var directory: File
    private val cipher = object : BytesCipher {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun encrypt(plain: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            return c.iv + c.doFinal(plain)
        }
        override fun decrypt(sealed: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.copyOfRange(0, 12)))
            return c.doFinal(sealed.copyOfRange(12, sealed.size))
        }
    }
    @Test fun lockedSaveKeepsOriginal() {
        val store = PairingStore(directory, cipher)
        val original = testPairing()
        store.save(original)
        assertThrows(PairingLockedException::class.java) { PairingEditor(store) { true }.save(testPairing("另一台")) }
        assertEquals(original.rawJson, store.load()!!.rawJson)
    }
    @Test fun lockedClearKeepsPairing() {
        val store = PairingStore(directory, cipher)
        store.save(testPairing())
        assertEquals("连接中不能更换或清除配对文件，请先断开。", assertThrows(PairingLockedException::class.java) { PairingEditor(store) { true }.clear() }.message)
        assertTrue(store.exists)
    }
    @Test fun unlockClearAndSaveUpdateMode() {
        val store = PairingStore(directory, cipher)
        var locked = true
        val editor = PairingEditor(store) { locked }
        store.save(testPairing())
        locked = false
        editor.clear()
        assertFalse(store.exists)
        assertEquals("未配置", ConnectionView.modeBadge(PairingStatus.None))
        val pairing = testPairing("另一台")
        editor.save(pairing)
        assertEquals("自用模式", ConnectionView.modeBadge(PairingStatus.of(store.load()!!)))
    }
}
