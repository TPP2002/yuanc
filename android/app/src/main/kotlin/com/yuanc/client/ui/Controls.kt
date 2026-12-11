package com.yuanc.client.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.yuanc.client.core.ui.StatusRow
import com.yuanc.client.core.ui.ViewTexts

enum class ButtonKind { Primary, Secondary, Quiet }
enum class IconKind { Plug, Layers, Key, Download, Chevron, Back }

@Composable
fun YcButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, busy: Boolean = false, kind: ButtonKind = ButtonKind.Primary, danger: Boolean = false) {
    val palette = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val focused by interaction.collectIsFocusedAsState()
    val shape = RoundedCornerShape(Tokens.radius)
    val background = when (kind) {
        ButtonKind.Primary -> if (busy) palette.actionHover else if (pressed) palette.actionPress else palette.action
        ButtonKind.Secondary -> if (pressed) palette.surface3 else palette.surface2
        ButtonKind.Quiet -> if (pressed) palette.surface3 else Color.Transparent
    }
    val edge = when (kind) {
        ButtonKind.Primary -> palette.action
        ButtonKind.Secondary -> palette.ctrlBorder
        ButtonKind.Quiet -> Color.Transparent
    }
    val textColor = if (danger) palette.bad else when (kind) {
        ButtonKind.Primary -> palette.actionText
        ButtonKind.Secondary -> palette.text
        ButtonKind.Quiet -> palette.text2
    }
    Box(modifier.alpha(if (enabled) 1f else .55f).then(if (focused) Modifier.border(2.dp, palette.focus, shape) else Modifier).background(background, shape).then(if (kind == ButtonKind.Quiet) Modifier else Modifier.border(1.dp, edge, shape)).clickable(interactionSource = interaction, indication = null, enabled = enabled, onClick = onClick).focusable(interactionSource = interaction, enabled = enabled).defaultMinSize(minHeight = Tokens.touch).padding(horizontal = Tokens.s4, vertical = Tokens.s2), contentAlignment = Alignment.Center) {
        Text(text, color = textColor, fontSize = Tokens.body, lineHeight = Tokens.buttonLine, fontWeight = if (kind == ButtonKind.Primary) FontWeight.Bold else FontWeight.Normal)
    }
}

@Composable
fun YcIcon(icon: IconKind, color: Color, modifier: Modifier = Modifier, strokeWidth: Float = 1.75f) {
    val paths = remember(icon) {
        val strings = when (icon) {
            IconKind.Plug -> listOf("M18 8v5a6 6 0 0 1-12 0V8z", "M12 22v-5", "M9 8V2M15 8V2", "M18 8v5a6 6 0 0 1-12 0V8z")
            IconKind.Layers -> listOf("m12 3 9 4.8-9 4.8-9-4.8z", "m12 3 9 4.8-9 4.8-9-4.8z", "m3 12.4 9 4.8 9-4.8", "m3 17 9 4.8 9-4.8")
            IconKind.Key -> listOf("M12.5 12H21M18 12v3.5M15 12v3")
            IconKind.Download -> listOf("M12 3v12", "m7 10 5 5 5-5", "M4 21h16")
            IconKind.Chevron -> listOf("m9 6 6 6-6 6")
            IconKind.Back -> listOf("m15 6-6 6 6 6")
        }
        strings.map { PathParser().parsePathString(it).toPath() }
    }
    Canvas(modifier) {
        scale(size.width / 24f, size.height / 24f, Offset.Zero) {
            if (icon == IconKind.Key) {
                drawCircle(color.copy(alpha = .18f), 4.5f, Offset(8f, 12f))
                drawCircle(color, 4.5f, Offset(8f, 12f), style = Stroke(strokeWidth))
            }
            paths.forEachIndexed { index, path ->
                if (index == 0 && (icon == IconKind.Plug || icon == IconKind.Layers)) drawPath(path, color.copy(alpha = .18f))
                else drawPath(path, color, style = Stroke(strokeWidth, cap = StrokeCap.Round, join = StrokeJoin.Round))
            }
        }
    }
}

@Composable
fun YcList(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth()) {
        Divider()
        content()
        Divider()
    }
}

@Composable
fun Divider() {
    Spacer(Modifier.fillMaxWidth().height(1.dp).background(LocalPalette.current.line))
}

@Composable
fun SectionTitle(text: String) {
    Text(text, fontWeight = FontWeight.Bold, modifier = Modifier.padding(bottom = Tokens.s2))
}

@Composable
fun Badge(text: String) {
    val palette = LocalPalette.current
    Text(text, Modifier.background(palette.neutralBg, RoundedCornerShape(4.dp)).padding(horizontal = Tokens.s2, vertical = 2.dp), color = palette.neutral, fontSize = Tokens.xs)
}

@Composable
fun StatusLine(row: StatusRow, onAction: (() -> Unit)? = null) {
    val palette = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val clickable = row.action != null && onAction != null
    val click = if (clickable) Modifier.clickable(interactionSource = interaction, indication = null, onClick = checkNotNull(onAction)) else Modifier
    Row(Modifier.fillMaxWidth().background(if (pressed) palette.surface3 else Color.Transparent).then(click).defaultMinSize(minHeight = Tokens.touch).padding(vertical = Tokens.s2), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Tokens.s3)) {
        StatusTile(row.tile, mark = true)
        Text(row.label, Modifier.width(Tokens.label), color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        Column(Modifier.weight(1f)) {
            val text = buildAnnotatedString {
                if (row.mono != null) {
                    withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(row.mono) }
                    append(ViewTexts.SEPARATOR)
                }
                append(row.value)
            }
            Text(text, color = palette.textTone(row.tone), fontSize = Tokens.body, lineHeight = Tokens.valueLine)
            row.secondary?.let { Text(it, color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine) }
        }
        if (clickable) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(ViewTexts.GO_OPEN, color = palette.text2, fontSize = Tokens.small)
                YcIcon(IconKind.Chevron, palette.text3, Modifier.size(20.dp))
            }
        }
    }
}

@Composable
fun NavRow(text: String, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val palette = LocalPalette.current
    Row(Modifier.fillMaxWidth().background(if (pressed) palette.surface3 else Color.Transparent).clickable(interactionSource = interaction, indication = null, onClick = onClick).defaultMinSize(minHeight = Tokens.touch), verticalAlignment = Alignment.CenterVertically) {
        Text(text, Modifier.weight(1f), fontWeight = FontWeight.Bold)
        YcIcon(IconKind.Chevron, palette.text3, Modifier.size(20.dp))
    }
}

@Composable
fun SelectedRadio() {
    val palette = LocalPalette.current
    Box(Modifier.size(20.dp).border(2.dp, palette.info, CircleShape), contentAlignment = Alignment.Center) {
        Spacer(Modifier.size(8.dp).background(palette.info, CircleShape))
    }
}

@Composable
fun TabItem(text: String, icon: IconKind, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val palette = LocalPalette.current
    Column(modifier.fillMaxHeight().selectable(selected = selected, role = Role.Tab, onClick = onClick), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Box(Modifier.size(56.dp, 30.dp).background(if (selected) palette.surface3 else Color.Transparent, RoundedCornerShape(15.dp)), contentAlignment = Alignment.Center) {
            YcIcon(icon, if (selected) palette.text else palette.text3, Modifier.size(22.dp))
        }
        Spacer(Modifier.height(2.dp))
        Text(text, fontSize = Tokens.small, lineHeight = Tokens.buttonLine, color = if (selected) palette.text else palette.text2, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal)
    }
}

@Composable
fun BackButton(onClick: () -> Unit) {
    Box(Modifier.size(Tokens.touch).semantics { contentDescription = UiTexts.BACK }.clickable(onClick = onClick), contentAlignment = Alignment.Center) {
        YcIcon(IconKind.Back, LocalPalette.current.text, Modifier.size(24.dp), 2f)
    }
}
