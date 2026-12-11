package com.yuanc.client.pairing

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import com.yuanc.client.core.pairing.PairingFile
import com.yuanc.client.core.pairing.PairingText
import com.yuanc.client.core.storage.PairingStore
import com.yuanc.client.core.storage.PairingEditor
import com.yuanc.client.core.storage.ConnectIntentStore
import com.yuanc.client.storage.KeystoreCipher
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.ByteArrayOutputStream

class PairingSaveException(cause: IOException) : IOException(cause)
class PairingRepository(context: Context) {
    private val store = PairingStore(File(context.filesDir, "pairing"), KeystoreCipher())
    private val editor = PairingEditor(store, locked = { ConnectIntentStore(File(context.filesDir, "session")).wanted })
    fun load(): PairingFile? = store.load()
    fun clear() = editor.clear()
    fun importFrom(resolver: ContentResolver, uri: Uri): PairingFile {
        val bytes = (resolver.openInputStream(uri) ?: throw FileNotFoundException()).use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            while (output.size() <= PairingText.MAX_BYTES) {
                val count = input.read(buffer, 0, minOf(buffer.size, PairingText.MAX_BYTES + 1 - output.size()))
                if (count < 0) break
                output.write(buffer, 0, count)
            }
            output.toByteArray()
        }
        val pairing = PairingFile.parse(PairingText.decode(bytes))
        try {
            editor.save(pairing)
        } catch (error: IOException) {
            throw PairingSaveException(error)
        }
        return pairing
    }
}
