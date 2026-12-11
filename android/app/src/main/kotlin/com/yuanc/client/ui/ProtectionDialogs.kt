package com.yuanc.client.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.ui.ViewTexts

@Composable
fun DisconnectDialog(onAction: (ProtectionAction) -> Unit) {
    val palette = LocalPalette.current
    val focus = remember { FocusRequester() }
    Dialog(onDismissRequest = { onAction(ProtectionAction.CancelDisconnect) }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(Modifier.fillMaxWidth().padding(horizontal = Tokens.s5).background(palette.surface, RoundedCornerShape(Tokens.heroRadius)).padding(start = Tokens.s5, end = Tokens.s5, top = Tokens.s5, bottom = Tokens.s4)) {
            Text(UiTexts.DISCONNECT_TITLE, fontSize = Tokens.large, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(Tokens.s2))
            Text(UiTexts.DISCONNECT_DESCRIPTION, color = palette.text2, lineHeight = Tokens.dialogLine)
            Spacer(Modifier.height(Tokens.s3))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Tokens.s2, Alignment.End)) {
                YcButton(UiTexts.CANCEL, { onAction(ProtectionAction.CancelDisconnect) }, Modifier.focusRequester(focus), kind = ButtonKind.Quiet)
                YcButton(ViewTexts.DISCONNECT, { onAction(ProtectionAction.ConfirmDisconnect) }, kind = ButtonKind.Secondary, danger = true)
            }
        }
        LaunchedEffect(Unit) { focus.requestFocus() }
    }
}

@Composable
fun ProtectionGuide(snapshot: TunnelSnapshot, protection: ProtectionUi, onAction: (ProtectionAction) -> Unit) {
    val palette = LocalPalette.current
    Dialog(onDismissRequest = { onAction(ProtectionAction.GuideDone) }, properties = DialogProperties(usePlatformDefaultWidth = false, dismissOnClickOutside = false)) {
        Column(Modifier.fillMaxWidth().padding(horizontal = Tokens.s5).background(palette.surface, RoundedCornerShape(Tokens.heroRadius)).padding(start = Tokens.s5, end = Tokens.s5, top = Tokens.s5, bottom = Tokens.s4).verticalScroll(rememberScrollState())) {
            Text(UiTexts.GUIDE_TITLE, fontSize = Tokens.large, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(Tokens.s4))
            val reading = snapshot.protection
            val vpnStatus = when {
                reading == null -> ViewTexts.PROTECTION_CHECKING
                reading.isProtected -> ViewTexts.PROTECTION_ON
                else -> ViewTexts.PROTECTION_OFF
            }
            GuideItem(UiTexts.GUIDE_VPN, UiTexts.GUIDE_VPN_DESCRIPTION, vpnStatus, reading?.isProtected == false, ViewTexts.GO_OPEN) { onAction(ProtectionAction.OpenVpnSettings) }
            Divider()
            GuideItem(UiTexts.GUIDE_BATTERY, UiTexts.GUIDE_BATTERY_DESCRIPTION, if (protection.batteryIgnored) UiTexts.BATTERY_OFF else UiTexts.BATTERY_ON, !protection.batteryIgnored, UiTexts.GO_SETTINGS) { onAction(ProtectionAction.OpenBatterySettings) }
            Divider()
            GuideItem(UiTexts.GUIDE_AUTOSTART, UiTexts.GUIDE_AUTOSTART_DESCRIPTION, null, false, UiTexts.GO_SETTINGS) { onAction(ProtectionAction.OpenAppDetails) }
            Spacer(Modifier.height(Tokens.s3))
            YcButton(UiTexts.GOT_IT, { onAction(ProtectionAction.GuideDone) }, Modifier.fillMaxWidth())
        }
    }
}

@Composable
private fun GuideItem(title: String, description: String, status: String?, warning: Boolean, button: String, onClick: () -> Unit) {
    val palette = LocalPalette.current
    Column(Modifier.fillMaxWidth().padding(vertical = Tokens.s3)) {
        Text(title, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(Tokens.s2))
        Text(description, color = palette.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            if (status != null) Text(status, Modifier.weight(1f), color = if (warning) palette.warn else palette.text2, fontSize = Tokens.small)
            else Spacer(Modifier.weight(1f))
            YcButton(button, onClick, kind = ButtonKind.Quiet)
        }
    }
}
