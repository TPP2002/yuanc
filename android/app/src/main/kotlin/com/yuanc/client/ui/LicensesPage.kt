package com.yuanc.client.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.yuanc.client.core.ui.LicenseRef
import com.yuanc.client.core.ui.LicenseText
import com.yuanc.client.core.ui.Notices

@Composable
fun rememberNotices(): Notices {
    val context = LocalContext.current
    return remember(context) { Notices.parse(context.assets.open("licenses/notices.json").bufferedReader().use { it.readText() }) }
}

@Composable
fun LicensesPage(notices: Notices, onLicense: (LicenseRef) -> Unit) {
    val palette = LocalPalette.current
    Column {
        YcList {
            notices.entries.forEachIndexed { index, entry ->
                if (index > 0) Divider()
                Column(Modifier.fillMaxWidth().padding(vertical = Tokens.s3)) {
                    Text(buildAnnotatedString {
                        withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append(entry.name) }
                        entry.version?.let {
                            append(" ")
                            withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(it) }
                        }
                    })
                    Text(entry.license, Modifier.padding(top = 2.dp), color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
                    entry.notices.forEach { Text(it, Modifier.padding(top = Tokens.s1), color = palette.text2, fontFamily = FontFamily.Monospace, fontSize = Tokens.small, lineHeight = Tokens.smallLine) }
                }
            }
        }
        Spacer(Modifier.height(Tokens.s6))
        SectionTitle(UiTexts.LICENSE_TEXT)
        YcList {
            notices.licenses.forEachIndexed { index, license ->
                if (index > 0) Divider()
                NavRow(license.title) { onLicense(license) }
            }
        }
    }
}

@Composable
fun LicensePage(license: LicenseRef) {
    val context = LocalContext.current
    val paragraphs = remember(license.file) { LicenseText.paragraphs(context.assets.open(license.file).bufferedReader().use { it.readText() }) }
    LazyColumn {
        items(paragraphs) { paragraph ->
            Text(paragraph, Modifier.padding(bottom = Tokens.s3), fontSize = Tokens.small, lineHeight = Tokens.smallLongLine)
        }
    }
}
