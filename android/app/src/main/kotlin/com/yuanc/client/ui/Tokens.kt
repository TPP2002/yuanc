package com.yuanc.client.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yuanc.client.core.ui.TextTone
import com.yuanc.client.core.ui.Tone

data class Palette(val bg: Color, val surface: Color, val surface2: Color, val surface3: Color, val line: Color, val lineStrong: Color, val ctrlBorder: Color, val text: Color, val text2: Color, val text3: Color, val ok: Color, val okBg: Color, val warn: Color, val warnBg: Color, val bad: Color, val badBg: Color, val info: Color, val infoBg: Color, val neutral: Color, val neutralBg: Color, val action: Color, val actionText: Color, val actionHover: Color, val actionPress: Color, val focus: Color, val spectra: Map<Tone, List<Color>>) {
    fun tone(tone: Tone): Color = when (tone) {
        Tone.N -> neutral
        Tone.Info -> info
        Tone.Warn -> warn
        Tone.Ok -> ok
        Tone.Bad -> bad
    }
    fun toneBg(tone: Tone): Color = when (tone) {
        Tone.N -> neutralBg
        Tone.Info -> infoBg
        Tone.Warn -> warnBg
        Tone.Ok -> okBg
        Tone.Bad -> badBg
    }
    fun textTone(tone: TextTone): Color = when (tone) {
        TextTone.Plain -> text
        TextTone.Muted -> text2
        TextTone.Warn -> warn
        TextTone.Bad -> bad
    }
}
private val infoSpec = listOf(Color(0xFF4a9eff), Color(0xFF4ad9c4), Color(0xFF6d8cff), Color(0xFF4a9eff))
private val warnSpec = listOf(Color(0xFFf0b429), Color(0xFFf5825b), Color(0xFFf6d365), Color(0xFFf0b429))
val LightPalette = Palette(
    Color(0xFFfbfbfa), Color(0xFFffffff), Color(0xFFf6f6f5), Color(0xFFeeeeed), Color(0xFFe4e4e2), Color(0xFFd2d2cf), Color(0xFF8a8a85),
    Color(0xFF1a1a19), Color(0xFF5c5c58), Color(0xFF6b6b66), Color(0xFF2c7a45), Color(0xFFe8f4ec), Color(0xFF7d5609), Color(0xFFfdf3e0), Color(0xFFb3382f), Color(0xFFfdecea), Color(0xFF2b5fa8), Color(0xFFe8f0fb), Color(0xFF6b6b66), Color(0xFFeeeeed), Color(0xFF1a1a19), Color(0xFFfbfbfa), Color(0xFF2e2e2c), Color(0xFF000000), Color(0xFF2b5fa8),
    mapOf(Tone.Info to infoSpec, Tone.Warn to warnSpec, Tone.Ok to listOf(Color(0xFF6fbf82), Color(0xFF2c7a45), Color(0xFFa8e6b9), Color(0xFF6fbf82)), Tone.Bad to listOf(Color(0xFFe0736a), Color(0xFF8a2f27), Color(0xFFf2a59d), Color(0xFFe0736a)), Tone.N to listOf(Color(0xFFc9c9c6), Color(0xFF8e8e89), Color(0xFFe4e4e2), Color(0xFFc9c9c6)))
)
val DarkPalette = Palette(
    Color(0xFF0d0d0e), Color(0xFF151516), Color(0xFF1b1b1d), Color(0xFF232326), Color(0xFF242426), Color(0xFF343437), Color(0xFF6a6a6f),
    Color(0xFFe7e7e8), Color(0xFF9a9a9e), Color(0xFF8d8d92), Color(0xFF6fbf82), Color(0xFF17251b), Color(0xFFd9a441), Color(0xFF241d10), Color(0xFFe0736a), Color(0xFF2a1715), Color(0xFF6d9eea), Color(0xFF141d2b), Color(0xFF8e8e8e), Color(0xFF232326), Color(0xFFe7e7e8), Color(0xFF0d0d0e), Color(0xFFd3d3d5), Color(0xFFffffff), Color(0xFF6d9eea),
    mapOf(Tone.Info to infoSpec, Tone.Warn to warnSpec, Tone.Ok to listOf(Color(0xFF6fbf82), Color(0xFF3f9a5c), Color(0xFFa8e6b9), Color(0xFF6fbf82)), Tone.Bad to listOf(Color(0xFFe0736a), Color(0xFFa63d33), Color(0xFFf2a59d), Color(0xFFe0736a)), Tone.N to listOf(Color(0xFF4a4a4e), Color(0xFF6a6a6f), Color(0xFF343437), Color(0xFF4a4a4e)))
)
object Tokens {
    val xs = 12.sp
    val small = 14.sp
    val body = 16.sp
    val large = 20.sp
    val title = 24.sp
    val heroTitle = 28.sp
    val heroTitleLine = 35.sp
    val bodyLine = 24.sp
    val smallLine = 21.sp
    val smallLongLine = 22.4.sp
    val valueLine = 23.2.sp
    val titleLine = 30.sp
    val buttonLine = 20.8.sp
    val dialogLine = 25.6.sp
    val s1 = 4.dp
    val s2 = 8.dp
    val s3 = 12.dp
    val s4 = 16.dp
    val s5 = 24.dp
    val s6 = 32.dp
    val touch = 48.dp
    val appbar = 56.dp
    val tabbar = 64.dp
    val label = 64.dp
    val radius = 6.dp
    val heroRadius = 14.dp
    const val drawMs = 600
    const val flowMs = 3400
    const val fastMs = 2400
}
