package com.yuanc.client.core.logging

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class RedactingLogTests {
    private var result = ""
    private val log = RedactingLog { result = it }
    @Test fun registered() {
        log.registerSecret("secret")
        log.write("a secret")
        assertEquals("a [已隐藏]", result)
    }
    @Test fun longestFirst() {
        log.registerSecret("abc")
        log.registerSecret("abcdef")
        log.write("abcdef")
        assertEquals("[已隐藏]", result)
    }
    @Test fun empty() {
        log.registerSecret(null)
        log.registerSecret("")
        log.write("abc")
        assertEquals("abc", result)
    }
    @Test fun bearer() {
        log.write("Bearer abc")
        assertEquals("Bearer [已隐藏]", result)
    }
    @Test fun labels() {
        log.write("password=abc, \"uuid\":\"xyz\", token:123")
        assertEquals("password=[已隐藏], \"uuid\":[已隐藏], token:[已隐藏]", result)
    }
    @Test fun unchanged() {
        log.write("普通信息")
        assertEquals("普通信息", result)
    }
}
