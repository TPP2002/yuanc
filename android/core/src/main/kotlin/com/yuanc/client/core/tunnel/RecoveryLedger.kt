package com.yuanc.client.core.tunnel

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

class RecoveryLedger(private val directory: File, private val now: () -> Long) {
    companion object {
        const val WINDOW_MS = 600_000L
        const val LIMIT = 5
    }
    private val file = File(directory, "recovery.json")
    private var records = try { Json.decodeFromString<List<Long>>(file.readText()).toMutableList() } catch (_: Exception) { mutableListOf<Long>() }
    fun record(): Int {
        val time = now()
        records.removeAll { it < time - WINDOW_MS }
        records.add(time)
        persist()
        return records.size
    }
    fun clear() { records.clear(); persist() }
    private fun persist() {
        try {
            Files.createDirectories(directory.toPath())
            val temporary = File(directory, "recovery.json.tmp")
            FileOutputStream(temporary).use {
                it.write(Json.encodeToString(records).toByteArray(Charsets.UTF_8))
                it.flush()
                it.fd.sync()
            }
            Files.move(temporary.toPath(), file.toPath(), REPLACE_EXISTING, ATOMIC_MOVE)
        } catch (_: Exception) {
        }
    }
}
