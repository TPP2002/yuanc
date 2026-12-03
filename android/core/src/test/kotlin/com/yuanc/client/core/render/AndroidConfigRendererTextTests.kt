package com.yuanc.client.core.render

import com.yuanc.client.core.testPairing
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class AndroidConfigRendererTextTests {
    @Test fun textMatchesRenderer() {
        val node = testPairing().node
        assertEquals(AndroidConfigRenderer.render(node).toString(), AndroidConfigRenderer.renderText(node))
    }
}
