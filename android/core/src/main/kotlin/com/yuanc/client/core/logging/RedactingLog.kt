package com.yuanc.client.core.logging

fun interface LogSink { fun write(message: String) }
object NullLogSink : LogSink { override fun write(message: String) {} }

class RedactingLog(private val destination: LogSink) : LogSink {
    private val gate = Any()
    private val secrets = mutableSetOf<String>()
    private val bearer = Regex("(?i)Bearer\\s+[^\\s\",;}]+")
    private val labelled = Regex("(?i)(\"?(?:refresh_token|session_token|token|password|hy2_password|uuid|private_key|authorization)\"?\\s*[:=]\\s*)(?:\"[^\"]*\"|[^\\s,;}]+)")
    fun registerSecret(value: String?) { if (!value.isNullOrEmpty()) synchronized(gate) { secrets.add(value) } }
    override fun write(message: String) = synchronized(gate) {
        var result = message
        secrets.sortedByDescending { it.length }.forEach { result = result.replace(it, "[已隐藏]") }
        result = bearer.replace(result, "Bearer [已隐藏]")
        result = labelled.replace(result) { it.groupValues[1] + "[已隐藏]" }
        destination.write(result)
    }
}
