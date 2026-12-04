package com.yuanc.client.ui

import android.content.ActivityNotFoundException
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.yuanc.client.core.ui.ConnectionView
import com.yuanc.client.core.ui.PairingStatus
import com.yuanc.client.core.ui.ViewTexts
import java.time.ZoneId

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AccountPage(pairing: PairingStatus, active: Boolean, importing: Boolean, importError: String?, clearError: String?, dialog: Boolean, preview: Boolean, onImport: () -> Unit, onDialog: (Boolean) -> Unit, onClear: () -> Unit) {
    val palette = LocalPalette.current
    val context = LocalContext.current
    val pair = ConnectionView.pairingRow(pairing, ZoneId.systemDefault())
    Column {
        SectionTitle(UiTexts.PAIRING)
        Text(pair.value, color = palette.textTone(pair.tone))
        pair.secondary?.let { Text(it, color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine) }
        (pairing as? PairingStatus.Ready)?.warning?.let { Text(it, color = palette.warn, fontSize = Tokens.small, lineHeight = Tokens.smallLine) }
        Spacer(Modifier.height(Tokens.s3))
        androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(Tokens.s2), verticalArrangement = Arrangement.spacedBy(Tokens.s2)) {
            YcButton(if (importing) ViewTexts.IMPORTING else if (pairing is PairingStatus.Ready) UiTexts.REIMPORT else UiTexts.IMPORT, onImport, enabled = !active && !importing, busy = importing)
            if (pairing !is PairingStatus.None) YcButton(UiTexts.CLEAR_PAIRING, { onDialog(true) }, enabled = !active && !importing, kind = ButtonKind.Quiet, danger = true)
        }
        if (active) Text(UiTexts.ACTIVE_WARNING, Modifier.padding(top = Tokens.s2), color = palette.warn, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        importError?.let { Text(it, Modifier.padding(top = Tokens.s2), color = palette.bad, fontSize = Tokens.small, lineHeight = Tokens.smallLine) }
        clearError?.let { Text(it, Modifier.padding(top = Tokens.s2), color = palette.bad, fontSize = Tokens.small, lineHeight = Tokens.smallLine) }
        Text(UiTexts.NOTE, Modifier.padding(top = Tokens.s3), color = palette.text3, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        Spacer(Modifier.height(Tokens.s6))
        SectionTitle(UiTexts.RECOMMENDATIONS)
        Text(UiTexts.RECOMMENDATIONS_DESCRIPTION, Modifier.padding(bottom = Tokens.s2), color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        fun open(action: String) {
            if (preview) return
            try {
                context.startActivity(Intent(action))
            } catch (_: ActivityNotFoundException) {
                try {
                    context.startActivity(Intent(Settings.ACTION_SETTINGS))
                } catch (_: ActivityNotFoundException) {
                }
            }
        }
        YcList {
            Recommendation(UiTexts.TIME_ZONE, UiTexts.TIME_ZONE_DESCRIPTION) { open(Settings.ACTION_DATE_SETTINGS) }
            Divider()
            Recommendation(UiTexts.LOCATION, UiTexts.LOCATION_DESCRIPTION) { open(Settings.ACTION_LOCATION_SOURCE_SETTINGS) }
            Divider()
            Recommendation(UiTexts.LANGUAGE, UiTexts.LANGUAGE_DESCRIPTION, null)
        }
    }
    if (dialog) {
        val focus = remember { FocusRequester() }
        Dialog(onDismissRequest = { onDialog(false) }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Column(Modifier.fillMaxWidth().padding(horizontal = Tokens.s5).background(palette.surface, RoundedCornerShape(Tokens.heroRadius)).padding(start = Tokens.s5, end = Tokens.s5, top = Tokens.s5, bottom = Tokens.s4)) {
                Text(UiTexts.CLEAR_TITLE, fontSize = Tokens.large, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(Tokens.s2))
                Text(UiTexts.CLEAR_DESCRIPTION, color = palette.text2, lineHeight = Tokens.dialogLine)
                Spacer(Modifier.height(Tokens.s3))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Tokens.s2, Alignment.End)) {
                    YcButton(UiTexts.CANCEL, { onDialog(false) }, Modifier.focusRequester(focus), kind = ButtonKind.Quiet)
                    YcButton(UiTexts.CLEAR, {
                        onDialog(false)
                        onClear()
                    }, kind = ButtonKind.Secondary, danger = true)
                }
            }
            // 确认框内容在单独的窗口里组合,焦点请求要放在框里,等「取消」挂上 focusRequester 后再发
            LaunchedEffect(Unit) { focus.requestFocus() }
        }
    }
}

@Composable
private fun Recommendation(title: String, description: String, action: (() -> Unit)?) {
    val palette = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val click = if (action == null) Modifier else Modifier.clickable(interactionSource = interaction, indication = null, onClick = action)
    Row(Modifier.fillMaxWidth().background(if (pressed) palette.surface3 else androidx.compose.ui.graphics.Color.Transparent).then(click).defaultMinSize(minHeight = Tokens.touch).padding(vertical = Tokens.s3), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Tokens.s3)) {
        Column(Modifier.weight(1f)) {
            Text(title, fontWeight = FontWeight.Bold)
            Text(description, color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        }
        if (action != null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(UiTexts.GO_SETTINGS, color = palette.text2, fontSize = Tokens.small)
                Spacer(Modifier.width(2.dp))
                YcIcon(IconKind.Chevron, palette.text3, Modifier.size(20.dp))
            }
        }
    }
}
