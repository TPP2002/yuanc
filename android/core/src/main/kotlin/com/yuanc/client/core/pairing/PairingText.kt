package com.yuanc.client.core.pairing

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

object PairingText {
    const val MAX_BYTES = 65536
    fun decode(bytes: ByteArray): String {
        try {
            if (bytes.size > MAX_BYTES) throw IllegalArgumentException()
            return Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")
        } catch (_: Exception) {
            throw PairingFormatException("配对文件格式不正确或缺少必填字段，请重新导出。")
        }
    }
}
