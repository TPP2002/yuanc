package com.yuanc.client.core.storage

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.*

class ConnectIntentStore(private val directory: File) {
    private val file = File(directory, "wanted")
    private val temporary = File(directory, "wanted.tmp")
    val wanted: Boolean get() = try { file.isFile } catch (_: Exception) { false }
    fun set(value: Boolean) {
        try {
            if (value) {
                Files.createDirectories(directory.toPath())
                FileOutputStream(temporary).use { it.flush(); it.fd.sync() }
                Files.move(temporary.toPath(), file.toPath(), REPLACE_EXISTING, ATOMIC_MOVE)
            } else {
                Files.deleteIfExists(file.toPath())
            }
        } catch (_: Exception) {
        }
    }
}
