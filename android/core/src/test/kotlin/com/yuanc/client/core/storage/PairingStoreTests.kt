package com.yuanc.client.core.storage

import com.yuanc.client.core.testPairing
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class PairingStoreTests {
    @TempDir lateinit var directory: File
    private val cipher = object : BytesCipher {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun encrypt(plain: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            return cipher.iv + cipher.doFinal(plain)
        }
        override fun decrypt(sealed: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.copyOfRange(0, 12)))
            return cipher.doFinal(sealed.copyOfRange(12, sealed.size))
        }
    }
    private fun store() = PairingStore(directory, cipher)
    @Test fun absent() {
        assertNull(store().load())
        assertFalse(store().exists)
    }
    @Test fun roundTrip() {
        val pair = testPairing()
        val store = store()
        store.save(pair)
        assertEquals(pair.rawJson, store.load()!!.rawJson)
        assertTrue(store.load()!!.rawJson.contains("保留"))
        assertEquals("手机", store.load()!!.displayName)
    }
    @Test fun encrypted() {
        val pair = testPairing()
        val store = store()
        store.save(pair)
        val text = store.file.readBytes().toString(Charsets.UTF_8)
        listOf(pair.node.uuid, pair.node.hy2Password, pair.node.hy2ObfsPassword, "ycpair/3").forEach {
            assertFalse(text.contains(it))
        }
        assertEquals(listOf("pairing.bin"), directory.list()!!.toList())
    }
    @Test fun broken() {
        val store = store()
        store.save(testPairing())
        store.file.writeBytes(byteArrayOf(1))
        assertEquals("保存的配对文件读不出来，请重新导入。", assertThrows(StoredPairingUnreadableException::class.java) { store.load() }.message)
    }
    @Test fun clear() {
        val store = store()
        store.save(testPairing())
        store.clear()
        store.clear()
        assertFalse(store.exists)
        assertNull(store.load())
    }
    @Test fun replace() {
        val store = store()
        store.save(testPairing())
        val next = testPairing("另一台")
        store.save(next)
        assertEquals(next.rawJson, store.load()!!.rawJson)
    }
}
