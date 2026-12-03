package com.yuanc.client.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val light = lightColorScheme(
    background = Color(0xfffbfbfa),
    surface = Color(0xffffffff),
    onBackground = Color(0xff1a1a19),
    onSurface = Color(0xff1a1a19),
    onSurfaceVariant = Color(0xff5c5c58),
    outline = Color(0xff6b6b66),
    primary = Color(0xff1a1a19),
    onPrimary = Color(0xfffbfbfa),
    secondary = Color(0xff2c7a45),
    tertiary = Color(0xff7d5609),
    error = Color(0xffb3382f),
)
private val dark = darkColorScheme(
    background = Color(0xff0d0d0e),
    surface = Color(0xff151516),
    onBackground = Color(0xffe7e7e8),
    onSurface = Color(0xffe7e7e8),
    onSurfaceVariant = Color(0xff9a9a9e),
    outline = Color(0xff8d8d92),
    primary = Color(0xffe7e7e8),
    onPrimary = Color(0xff0d0d0e),
    secondary = Color(0xff6fbf82),
    tertiary = Color(0xffd9a441),
    error = Color(0xffe0736a),
)
@Composable fun YcTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) dark else light, content = content)
}
