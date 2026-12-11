package com.yuanc.client.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.SubcomposeLayout
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.ui.Busy
import com.yuanc.client.core.ui.ConnectionView
import com.yuanc.client.core.ui.HeroAction
import com.yuanc.client.core.ui.PairingStatus
import java.time.ZoneId

@Composable
fun ConnectPage(snapshot: TunnelSnapshot, pairing: PairingStatus, busy: Busy, local: String?, protection: ProtectionUi, onProtection: (ProtectionAction) -> Unit, onAction: (HeroAction) -> Unit) {
    val hero = ConnectionView.hero(snapshot, pairing, busy)
    val message = ConnectionView.message(snapshot, local)
    val exit = ConnectionView.exitRow(snapshot)
    val pair = ConnectionView.pairingRow(pairing, ZoneId.systemDefault())
    val guard = ConnectionView.protectionRow(snapshot, protection.last)
    val palette = LocalPalette.current
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val viewportHeight = constraints.maxHeight
        SubcomposeLayout(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) { constraints ->
            val width = constraints.maxWidth
            val loose = Constraints(maxWidth = width)
            val top = subcompose("hero") {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    StatusTile(hero.tile)
                    Spacer(Modifier.height(Tokens.s2))
                    Text(hero.title, fontSize = Tokens.heroTitle, lineHeight = Tokens.heroTitleLine, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.height(Tokens.s2))
                    Text(hero.subtitle, Modifier.widthIn(max = 320.dp), color = palette.textTone(hero.subtitleTone), fontSize = Tokens.small, lineHeight = Tokens.smallLine, minLines = 2, maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center)
                }
            }.single().measure(loose)
            val bottom = subcompose("bottom") {
                Column(Modifier.fillMaxWidth()) {
                    Text(message?.text ?: "", Modifier.heightIn(min = 42.dp), color = palette.textTone(message?.tone ?: com.yuanc.client.core.ui.TextTone.Muted), fontSize = Tokens.small, lineHeight = Tokens.smallLine)
                    Spacer(Modifier.height(Tokens.s3))
                    YcList {
                        StatusLine(exit)
                        Divider()
                        StatusLine(guard) { onProtection(ProtectionAction.OpenVpnSettings) }
                        Divider()
                        StatusLine(pair)
                    }
                    Spacer(Modifier.height(Tokens.s5))
                    val secondary = hero.secondary
                    if (secondary != null) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Tokens.s2)) {
                            YcButton(hero.actionLabel, { onAction(hero.action) }, Modifier.weight(1f), hero.actionEnabled, hero.actionBusy)
                            YcButton(checkNotNull(hero.secondaryLabel), { onAction(secondary) }, Modifier.weight(1f), hero.actionEnabled, busy == Busy.Disconnecting, ButtonKind.Secondary)
                        }
                    } else YcButton(hero.actionLabel, { onAction(hero.action) }, Modifier.fillMaxWidth(), hero.actionEnabled, hero.actionBusy)
                }
            }.single().measure(loose)
            val gap = 24.dp.roundToPx()
            val height = maxOf(viewportHeight, top.height + bottom.height + gap * 2)
            val available = height - bottom.height - gap
            val topY = maxOf(gap, (available - top.height) / 2)
            layout(width, height) {
                top.placeRelative(0, topY)
                bottom.placeRelative(0, height - bottom.height)
            }
        }
    }
}
