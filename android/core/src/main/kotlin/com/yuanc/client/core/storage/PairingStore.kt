package com.yuanc.client.core.storage

import com.yuanc.client.core.pairing.PairingFile
import com.yuanc.client.core.pairing.PairingText
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.*

class StoredPairingUnreadableException(cause: Throwable?) : Exception("保存的配对文件读不出来，请重新导入。", cause)
class PairingStore(private val directory: File, private val cipher: BytesCipher) {
    companion object {
        private val gate = Any()
    }
    val file = File(directory, "pairing.bin")
    private val temporary = File(directory, "pairing.bin.tmp")
    val exists: Boolean get() = synchronized(gate) { file.exists() }
    fun save(pairing: PairingFile) = synchronized(gate) {
        try {
            Files.createDirectories(directory.toPath())
            FileOutputStream(temporary).use {
                it.write(cipher.encrypt(pairing.rawJson.toByteArray(Charsets.UTF_8)))
                it.flush()
                it.fd.sync()
            }
            Files.move(temporary.toPath(), file.toPath(), REPLACE_EXISTING, ATOMIC_MOVE)
        } catch (error: Exception) {
            temporary.delete()
            throw error
        }
        Unit
    }
    fun load(): PairingFile? = synchronized(gate) {
        if (!file.exists()) return@synchronized null
        try {
            PairingFile.parse(PairingText.decode(cipher.decrypt(file.readBytes())))
        } catch (error: Exception) {
            throw StoredPairingUnreadableException(error)
        }
    }
    fun clear() = synchronized(gate) {
        Files.deleteIfExists(file.toPath())
        Files.deleteIfExists(temporary.toPath())
        Unit
    }
}
