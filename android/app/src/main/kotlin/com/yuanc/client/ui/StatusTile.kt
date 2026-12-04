package com.yuanc.client.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp
import com.yuanc.client.core.ui.Flow
import com.yuanc.client.core.ui.Glyph
import com.yuanc.client.core.ui.TileSpec
import com.yuanc.client.core.ui.Tone

private val ease = CubicBezierEasing(.42f, 0f, .58f, 1f)
private val spinEase = CubicBezierEasing(.45f, 0f, .2f, 1f)
private val waveEase = CubicBezierEasing(.2f, 0f, .4f, 1f)
private val drawEase = CubicBezierEasing(0f, 0f, 0f, 1f)

private fun phase(time: Float, duration: Float, delay: Float = 0f): Float = ((time - delay + 528000f) % duration) / duration
private fun pulse(t: Float): Float = if (t < .5f) ease.transform(t * 2f) else ease.transform((1f - t) * 2f)
private fun bar(t: Float): Float = when {
    t < .15f -> .25f
    t < .55f -> .25f + .75f * ease.transform((t - .15f) / .4f)
    t < .75f -> 1f
    else -> 1f - .75f * ease.transform((t - .75f) / .25f)
}

@Composable
fun StatusTile(spec: TileSpec, mark: Boolean = false, modifier: Modifier = Modifier) {
    val palette = LocalPalette.current
    val animations = LocalAnimationsOn.current
    val clock = if (animations) {
        val transition = rememberInfiniteTransition(label = "tile")
        val value by transition.animateFloat(0f, 528000f, infiniteRepeatable(tween(528000, easing = LinearEasing), RepeatMode.Restart), label = "clock")
        value
    } else 0f
    val check = remember { Animatable(1f) }
    var previousFilled by remember { mutableStateOf(spec.filled) }
    LaunchedEffect(spec.filled, animations) {
        if (animations && spec.filled && !previousFilled && !mark) {
            check.snapTo(0f)
            check.animateTo(1f, tween(600, easing = drawEase))
        } else {
            check.snapTo(1f)
        }
        previousFilled = spec.filled
    }
    val paths = remember {
        fun path(value: String): Path = PathParser().parsePathString(value).toPath()
        mapOf(
            Glyph.Bars to listOf(path("M5.5 19h13"), path("M7.5 16.5v-3.5"), path("M12 16.5v-7"), path("M16.5 16.5v-10.5")),
            Glyph.Check to listOf(path("m7 12.4 3.3 3.3 6.7-7.4")),
            Glyph.Spin to listOf(path("M7 12.6a5 5 0 1 0 1.6-3.7"), path("M6.4 6.2v3.4h3.4")),
            Glyph.Ask to listOf(path("M9.4 9.3a2.7 2.7 0 1 1 3.9 2.3c-1 .5-1.3 1.1-1.3 2.1")),
            Glyph.Bang to listOf(path("M12 7v5.5")),
            Glyph.X to listOf(path("m8.5 8.5 7 7M15.5 8.5l-7 7")),
            Glyph.Plug to listOf(path("M12 20v-3.5"), path("M9.5 9V5M14.5 9V5"), path("M17 9v3.5a5 5 0 0 1-10 0V9z")),
        )
    }
    Canvas(modifier.size(if (mark) 20.dp else 160.dp)) {
        val unit = size.width / (if (mark) 20f else 160f)
        val center = Offset(size.width / 2f, size.height / 2f)
        val tone = palette.tone(spec.tone)
        val background = palette.toneBg(spec.tone)
        val flowing = spec.flow != Flow.None
        if (!mark) {
            if (animations && spec.filled && !flowing) {
                listOf(0f, 1500f).forEach { delay ->
                    val p = waveEase.transform(phase(clock, 3000f, delay))
                    drawCircle(tone.copy(alpha = .35f * (1f - p)), (60f + 20f * p) * unit, center)
                }
            }
            if (flowing) {
                if (animations) {
                    drawCircle(background, 74f * unit, center, style = Stroke(3f * unit))
                    val colors = palette.spectra.getValue(spec.tone)
                    val transparent = colors.first().copy(alpha = 0f)
                    val gradient = Brush.sweepGradient(0f to transparent, .35f to transparent, .36f to colors[0], .57f to colors[1], .78f to colors[2], 1f to colors[3], center = center)
                    val duration = if (spec.flow == Flow.Fast) 1100f else 1600f
                    val direction = if (spec.flow == Flow.Reverse) -1f else 1f
                    rotate(phase(clock, duration) * 360f * direction, center) {
                        drawCircle(gradient, 74f * unit, center, style = Stroke(3f * unit))
                    }
                } else {
                    drawCircle(tone, 74f * unit, center, style = Stroke(3f * unit))
                }
            }
            drawCircle(if (spec.filled) tone else background, 60f * unit, center)
        }
        val ink = if (!mark && spec.filled) palette.bg else tone
        val glyphSize = (if (mark) 20f else 56f) * unit
        val factor = glyphSize / 24f
        val origin = Offset(center.x - glyphSize / 2f, center.y - glyphSize / 2f)
        translate(origin.x, origin.y) {
            scale(factor, factor, Offset.Zero) {
                val stroke = Stroke(if (mark) 2.2f else 1.75f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                val parts = paths[spec.glyph].orEmpty()
                when (spec.glyph) {
                    Glyph.Ring -> drawCircle(ink, 4.6f, Offset(12f, 12f), style = Stroke(stroke.width, cap = StrokeCap.Round, pathEffect = PathEffect.dashPathEffect(floatArrayOf(2.3f, 2.3f))))
                    Glyph.Dots -> (0..2).forEach { index ->
                        val p = if (animations && spec.tone == Tone.Info) pulse(phase(clock, 1600f, index * 200f)) else 1f
                        drawCircle(ink.copy(alpha = if (animations && spec.tone == Tone.Info) .3f + .7f * p else 1f), 1.7f, Offset(6.5f + index * 5.5f, 12f - if (animations && spec.tone == Tone.Info) 1.6f * p else 0f))
                    }
                    Glyph.Bars -> {
                        drawPath(parts[0], ink.copy(alpha = .45f), style = stroke)
                        (0..2).forEach { index ->
                            val p = if (animations && flowing) bar(phase(clock, 2400f, index * 250f)) else 1f
                            scale(1f, p, Offset(0f, 16.5f)) { drawPath(parts[index + 1], ink, style = stroke) }
                        }
                    }
                    Glyph.Spin -> {
                        val p = phase(clock, 3200f)
                        val degrees = if (!animations || !flowing || p < .15f) 0f else if (p >= .6f) -360f else -360f * spinEase.transform((p - .15f) / .45f)
                        rotate(degrees, Offset(11.7f, 11.2f)) { parts.forEach { drawPath(it, ink, style = stroke) } }
                    }
                    Glyph.Ask -> {
                        val p = if (animations && flowing) pulse(phase(clock, 2400f)) else 0f
                        scale(1f - .1f * p, 1f - .1f * p, Offset(12f, 12f)) {
                            drawPath(parts[0], ink.copy(alpha = 1f - .55f * p), style = stroke)
                            drawCircle(ink.copy(alpha = 1f - .55f * p), 1.4f, Offset(12f, 17.4f))
                        }
                    }
                    Glyph.Bang -> {
                        drawPath(parts[0], ink, style = stroke)
                        drawCircle(ink, 1.4f, Offset(12f, 16.8f))
                    }
                    Glyph.Check -> {
                        val path = parts[0]
                        if (!mark && spec.filled && check.value < 1f) {
                            val measure = PathMeasure()
                            val segment = Path()
                            measure.setPath(path, false)
                            measure.getSegment(0f, measure.length * check.value, segment, true)
                            drawPath(segment, ink, style = stroke)
                        } else drawPath(path, ink, style = stroke)
                    }
                    else -> parts.forEach { drawPath(it, ink, style = stroke) }
                }
            }
        }
    }
}
