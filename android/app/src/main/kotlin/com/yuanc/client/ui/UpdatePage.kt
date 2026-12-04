package com.yuanc.client.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.yuanc.client.BuildConfig

@Composable
fun VersionRows(applicationId: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(Tokens.s2)) {
        KeyValue(UiTexts.APP_VERSION, BuildConfig.VERSION_NAME)
        KeyValue(UiTexts.KERNEL_VERSION, BuildConfig.KERNEL_VERSION)
        if (applicationId != null) KeyValue(UiTexts.APP_ID, applicationId)
    }
}

@Composable
private fun KeyValue(label: String, value: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(Tokens.s3)) {
        Text(label, Modifier.width(80.dp), color = LocalPalette.current.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        Text(value, fontFamily = FontFamily.Monospace, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
    }
}

@Composable
fun UpdatePage(onAbout: () -> Unit) {
    Column {
        SectionTitle(UiTexts.VERSION)
        VersionRows()
        Spacer(Modifier.height(Tokens.s6))
        YcList { NavRow(UiTexts.ABOUT, onAbout) }
    }
}
