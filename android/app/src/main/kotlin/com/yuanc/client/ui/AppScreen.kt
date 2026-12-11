package com.yuanc.client.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.ui.Busy
import com.yuanc.client.core.ui.ConnectionView
import com.yuanc.client.core.ui.HeroAction
import com.yuanc.client.core.ui.PairingStatus

enum class Tab { Connect, Scope, Account, Update }
enum class Page { About, Licenses, Gpl, Apache }

@Composable
fun AppScreen(snapshot: TunnelSnapshot, pairing: PairingStatus, loaded: Boolean, busy: Busy, local: String?, importError: String?, clearError: String?, preview: PreviewState?, onAction: (HeroAction) -> Unit, onClear: () -> Unit, protection: ProtectionUi, onProtection: (ProtectionAction) -> Unit) {
    var tabName by rememberSaveable { mutableStateOf((preview?.tab ?: Tab.Connect).name) }
    var stackNames by rememberSaveable { mutableStateOf(preview?.stack?.joinToString(",") { it.name } ?: "") }
    var dialog by rememberSaveable { mutableStateOf(preview?.clearDialog ?: false) }
    val tab = Tab.valueOf(tabName)
    val stack = stackNames.split(',').filter { it.isNotEmpty() }.map(Page::valueOf)
    val page = if (tab == Tab.Update) stack.lastOrNull() else null
    val palette = LocalPalette.current
    val notices = rememberNotices()
    fun changeStack(next: List<Page>) { stackNames = next.joinToString(",") { it.name } }
    fun back() {
        if (preview != null) return
        if (page != null) changeStack(stack.dropLast(1)) else tabName = Tab.Connect.name
    }
    BackHandler(enabled = preview == null && (page != null || tab != Tab.Connect)) { back() }
    val license = when (page) {
        Page.Gpl -> notices.licenses.firstOrNull { it.id == "GPL-3.0" }
        Page.Apache -> notices.licenses.firstOrNull { it.id == "Apache-2.0" }
        else -> null
    }
    val title = when (page) {
        Page.About -> UiTexts.ABOUT
        Page.Licenses -> UiTexts.LICENSES
        Page.Gpl, Page.Apache -> license?.short ?: ""
        null -> when (tab) {
            Tab.Connect -> UiTexts.TAB_CONNECT
            Tab.Scope -> UiTexts.SCOPE
            Tab.Account -> UiTexts.ACCOUNT
            Tab.Update -> UiTexts.UPDATE
        }
    }
    Column(Modifier.fillMaxSize().background(palette.bg).windowInsetsPadding(WindowInsets.displayCutout.only(WindowInsetsSides.Horizontal))) {
        Spacer(Modifier.windowInsetsTopHeight(WindowInsets.statusBars))
        Row(Modifier.fillMaxWidth().height(Tokens.appbar).padding(horizontal = Tokens.s4), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Tokens.s3)) {
            if (page != null) BackButton(::back)
            Text(title, fontSize = Tokens.title, lineHeight = Tokens.titleLine, fontWeight = FontWeight.Bold)
            if (page == null && tab != Tab.Update) Badge(ConnectionView.modeBadge(pairing))
        }
        val scrolling = tab != Tab.Connect && license == null
        val contentModifier = Modifier.weight(1f).fillMaxWidth().padding(start = Tokens.s4, end = Tokens.s4, top = Tokens.s2, bottom = Tokens.s4)
        Box(if (scrolling) contentModifier.verticalScroll(rememberScrollState()) else contentModifier) {
            if (loaded) {
                when {
                    license != null -> LicensePage(license)
                    page == Page.Licenses -> LicensesPage(notices) { selected -> if (preview == null) changeStack(stack + if (selected.id == "GPL-3.0") Page.Gpl else Page.Apache) }
                    page == Page.About -> AboutPage { if (preview == null) changeStack(stack + Page.Licenses) }
                    tab == Tab.Connect -> ConnectPage(snapshot, pairing, busy, local, protection, { if (preview == null) onProtection(it) }) { if (preview == null) onAction(it) }
                    tab == Tab.Scope -> ScopePage()
                    tab == Tab.Account -> AccountPage(pairing, ConnectionView.locksPairing(snapshot), busy == Busy.Importing, importError, clearError, dialog, preview != null, { if (preview == null) onAction(HeroAction.Import) }, { if (preview == null) dialog = it }, { if (preview == null) onClear() })
                    else -> UpdatePage { if (preview == null) changeStack(stack + Page.About) }
                }
            }
        }
        Column(Modifier.fillMaxWidth().background(palette.surface)) {
            Divider()
            Row(Modifier.fillMaxWidth().height(Tokens.tabbar)) {
                listOf(Triple(Tab.Connect, UiTexts.TAB_CONNECT, IconKind.Plug), Triple(Tab.Scope, UiTexts.SCOPE, IconKind.Layers), Triple(Tab.Account, UiTexts.ACCOUNT, IconKind.Key), Triple(Tab.Update, UiTexts.UPDATE, IconKind.Download)).forEach { (item, label, icon) ->
                    TabItem(label, icon, item == tab, {
                        if (preview == null) {
                            if (item == tab) changeStack(emptyList())
                            tabName = item.name
                        }
                    }, Modifier.weight(1f))
                }
            }
            Spacer(Modifier.windowInsetsBottomHeight(WindowInsets.navigationBars))
        }
    }
    if (protection.guide) ProtectionGuide(snapshot, protection) { if (preview == null) onProtection(it) }
    if (protection.disconnectDialog) DisconnectDialog { if (preview == null) onProtection(it) }
}
