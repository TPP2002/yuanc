package com.yuanc.client.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import com.yuanc.client.BuildConfig

@Composable
fun AboutPage(onLicenses: () -> Unit) {
    Column {
        Text(UiTexts.APP_NAME, fontSize = Tokens.large, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(Tokens.s3))
        VersionRows(applicationId = BuildConfig.APPLICATION_ID)
        Spacer(Modifier.height(Tokens.s3))
        Text(UiTexts.ABOUT_DESCRIPTION, color = LocalPalette.current.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLongLine)
        Spacer(Modifier.height(Tokens.s6))
        YcList { NavRow(UiTexts.LICENSES, onLicenses) }
    }
}
