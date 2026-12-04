package com.yuanc.client.core.ui

import java.time.ZoneId
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class ExportTimeTests {
    @Test fun shanghai() {
        assertEquals("2026-10-22 08:00", ExportTime.format("2026-10-22T00:00:00+00:00", ZoneId.of("Asia/Shanghai")))
    }
    @Test fun sydney() {
        assertEquals("2026-10-22 11:00", ExportTime.format("2026-10-22T00:00:00+00:00", ZoneId.of("Australia/Sydney")))
    }
    @Test fun utc() {
        assertEquals("2026-12-04 07:27", ExportTime.format("2026-12-04T07:27:05Z", ZoneId.of("UTC")))
    }
    @Test fun invalidRemainsUnchanged() {
        assertEquals("昨天", ExportTime.format("昨天", ZoneId.of("UTC")))
    }
    @Test fun emptyValues() {
        assertNull(ExportTime.format(null, ZoneId.of("UTC")))
        assertNull(ExportTime.format("  ", ZoneId.of("UTC")))
    }
    @Test fun labels() {
        val zone = ZoneId.of("UTC")
        assertEquals(PairingLabel("手机", "2026-12-04 07:27 导出"), ExportTime.pairingLabel("手机", "2026-12-04T07:27:05Z", zone))
        assertEquals(PairingLabel("手机", null), ExportTime.pairingLabel("手机", null, zone))
        assertEquals(PairingLabel("2026-12-04 07:27 导出", null), ExportTime.pairingLabel(null, "2026-12-04T07:27:05Z", zone))
        assertEquals(PairingLabel("未注明导出时间", null), ExportTime.pairingLabel(null, null, zone))
    }
}
