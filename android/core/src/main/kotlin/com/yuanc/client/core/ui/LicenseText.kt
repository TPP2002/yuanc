package com.yuanc.client.core.ui

object LicenseText {
    fun paragraphs(text: String): List<String> {
        val result = mutableListOf<String>()
        val lines = mutableListOf<String>()
        fun flush() {
            if (lines.isNotEmpty()) result.add(lines.joinToString(" "))
            lines.clear()
        }
        text.replace("\r\n", "\n").replace('\r', '\n').split('\n').forEach { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) flush() else lines.add(trimmed)
        }
        flush()
        return result
    }
}
