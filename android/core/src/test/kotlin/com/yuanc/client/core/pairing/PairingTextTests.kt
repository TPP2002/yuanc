package com.yuanc.client.core.pairing

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PairingTextTests {
    private val error = "配对文件格式不正确或缺少必填字段，请重新导出。"
    @Test fun utf8() {
        assertEquals("文字", PairingText.decode("文字".toByteArray()))
    }
    @Test fun bom() {
        assertEquals("abc", PairingText.decode(byteArrayOf(-17, -69, -65) + "abc".toByteArray()))
    }
    @Test fun tooLarge() {
        assertEquals(error, assertThrows(PairingFormatException::class.java) { PairingText.decode(ByteArray(65537)) }.message)
    }
    @Test fun invalid() {
        assertEquals(error, assertThrows(PairingFormatException::class.java) { PairingText.decode(byteArrayOf(-1)) }.message)
    }
}
