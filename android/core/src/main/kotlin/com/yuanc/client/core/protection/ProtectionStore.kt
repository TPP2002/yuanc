package com.yuanc.client.core.protection

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

class ProtectionStore(private val directory: File) {
    private val file = File(directory, "last.json")
    fun save(reading: ProtectionReading) {
        try {
            Files.createDirectories(directory.toPath())
            val temporary = File(directory, "last.json.tmp")
            FileOutputStream(temporary).use {
                it.write(Json.encodeToString(reading).toByteArray(Charsets.UTF_8))
                it.flush()
                it.fd.sync()
            }
            Files.move(temporary.toPath(), file.toPath(), REPLACE_EXISTING, ATOMIC_MOVE)
        } catch (_: Exception) {
        }
    }
    fun load(): ProtectionReading? = try { Json.decodeFromString(file.readText()) } catch (_: Exception) { null }
}
