package com.yuanc.client.core.ui

import java.io.File
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class NoticesTests {
    private val assets = File(System.getProperty("yc.repoRoot"), "android/app/src/main/assets")
    private fun source() = File(assets, "licenses/notices.json").readText()
    @Test fun assets() {
        val notices = Notices.parse(source())
        assertEquals(listOf("澳洲出口客户端", "sing-box", "AndroidX 与 Jetpack Compose", "Kotlin 与 kotlinx 库", "Guava ListenableFuture"), notices.entries.map { it.name })
        assertEquals("1.14.7", notices.entries[1].version)
        assertEquals(listOf("GPL 3.0", "Apache 2.0"), notices.licenses.map { it.short })
        notices.licenses.forEach { assertTrue(File(assets, it.file).isFile) }
    }
    @Test fun unknownField() {
        assertThrows(Exception::class.java) { Notices.parse(source().replaceFirst("{", "{\"extra\": 1,")) }
    }
    @Test fun malformed() {
        assertThrows(Exception::class.java) { Notices.parse("{") }
    }
}
