package com.yuanc.client.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.text.TextStyle

val LocalPalette = staticCompositionLocalOf { LightPalette }

@Composable
fun YcTheme(content: @Composable () -> Unit) {
    val palette = if (isSystemInDarkTheme()) DarkPalette else LightPalette
    val animations = rememberAnimationsOn()
    CompositionLocalProvider(LocalPalette provides palette, LocalContentColor provides palette.text, LocalAnimationsOn provides animations) {
        ProvideTextStyle(TextStyle(fontSize = Tokens.body, lineHeight = Tokens.bodyLine), content = content)
    }
}
