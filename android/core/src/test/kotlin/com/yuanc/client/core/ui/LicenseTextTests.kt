package com.yuanc.client.core.ui

import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class LicenseTextTests {
    private fun asset(name: String) = File(System.getProperty("yc.repoRoot"), "android/app/src/main/assets/licenses/$name").readText()
    @Test fun gpl() {
        val paragraphs = LicenseText.paragraphs(asset("GPL-3.0.txt"))
        assertEquals(122, paragraphs.size)
        assertEquals("GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007", paragraphs[0])
        assertEquals("Preamble", paragraphs[2])
    }
    @Test fun apache() {
        val paragraphs = LicenseText.paragraphs(asset("Apache-2.0.txt"))
        assertEquals(33, paragraphs.size)
        assertEquals("Apache License Version 2.0, January 2004 http://www.apache.org/licenses/", paragraphs[0])
    }
    @Test fun mixedLineEndings() {
        assertEquals(listOf("one two  spaces", "three"), LicenseText.paragraphs(" one\r\n two  spaces\r \rthree"))
    }
    @Test fun empty() {
        assertEquals(emptyList<String>(), LicenseText.paragraphs(" \n\r\n"))
    }
}
