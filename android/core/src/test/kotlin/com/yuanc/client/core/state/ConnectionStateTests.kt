package com.yuanc.client.core.state

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class ConnectionStateTests {
    @Test fun labels() { assertEquals(listOf("未连接", "连接中", "已连接", "重连中", "需重新登录", "需人工处理"), ConnectionState.entries.map { it.label }) }
}
