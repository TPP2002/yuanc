package com.yuanc.client.core.ui

import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.tunnel.TunnelSnapshot
import java.time.ZoneId

enum class Busy { None, Connecting, Disconnecting, Importing }
enum class HeroAction { Import, Connect, Disconnect }
data class HeroView(val tile: TileSpec, val title: String, val subtitle: String, val subtitleTone: TextTone, val action: HeroAction, val actionLabel: String, val actionEnabled: Boolean, val actionBusy: Boolean)
data class MessageLine(val text: String, val tone: TextTone)
data class StatusRow(val tile: TileSpec, val label: String, val mono: String?, val value: String, val secondary: String?, val tone: TextTone)

object ConnectionView {
    fun active(state: ConnectionState): Boolean = state in setOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)
    fun hero(snapshot: TunnelSnapshot, pairing: PairingStatus, busy: Busy): HeroView {
        fun view(tile: TileSpec, title: String, subtitle: String, tone: TextTone, action: HeroAction, label: String) =
            HeroView(tile, title, subtitle, tone, action, label, true, false)
        val base = when {
            !active(snapshot.state) && pairing is PairingStatus.None -> view(TileSpec(Tone.N, Glyph.Plug), ViewTexts.NEED_PAIR, ViewTexts.PAIR_HELP, TextTone.Muted, HeroAction.Import, ViewTexts.IMPORT)
            !active(snapshot.state) && pairing is PairingStatus.Unreadable -> view(TileSpec(Tone.Bad, Glyph.Bang), ViewTexts.NEED_REIMPORT, ViewTexts.PAIR_UNREADABLE, TextTone.Bad, HeroAction.Import, ViewTexts.IMPORT)
            else -> when (snapshot.state) {
                ConnectionState.Disconnected -> view(TileSpec(Tone.N, Glyph.Ring), ViewTexts.DISCONNECTED, ViewTexts.DISCONNECTED_SUB, TextTone.Muted, HeroAction.Connect, ViewTexts.CONNECT)
                ConnectionState.Connecting -> view(TileSpec(Tone.Info, Glyph.Bars, Flow.Forward), ViewTexts.CONNECTING, ViewTexts.CONNECTING_SUB, TextTone.Muted, HeroAction.Disconnect, ViewTexts.DISCONNECT)
                ConnectionState.Connected -> {
                    val subtitle = when (snapshot.exit) {
                        ExitStatus.Mismatch -> ViewTexts.MISMATCH_SUB
                        ExitStatus.Unverifiable -> ViewTexts.UNVERIFIABLE_SUB
                        else -> ViewTexts.CONNECTED_SUB
                    }
                    val tone = when (snapshot.exit) {
                        ExitStatus.Mismatch -> TextTone.Bad
                        ExitStatus.Unverifiable -> TextTone.Warn
                        else -> TextTone.Muted
                    }
                    view(TileSpec(Tone.Ok, Glyph.Check, filled = true), ViewTexts.CONNECTED, subtitle, tone, HeroAction.Disconnect, ViewTexts.DISCONNECT)
                }
                ConnectionState.Reconnecting -> view(TileSpec(Tone.Info, Glyph.Spin, Flow.Reverse), ViewTexts.RECONNECTING, ViewTexts.RECONNECTING_SUB, TextTone.Muted, HeroAction.Disconnect, ViewTexts.DISCONNECT)
                ConnectionState.NeedsLogin -> view(TileSpec(Tone.Warn, Glyph.Ask, Flow.Fast), ViewTexts.NEED_LOGIN, snapshot.message ?: ViewTexts.LOGIN_SUB, TextTone.Warn, HeroAction.Connect, ViewTexts.CONNECT)
                ConnectionState.NeedsManual -> view(TileSpec(Tone.Bad, Glyph.Bang), ViewTexts.NEED_MANUAL, snapshot.message ?: ViewTexts.MANUAL_SUB, TextTone.Bad, HeroAction.Connect, ViewTexts.CONNECT)
            }
        }
        val busyLabel = when {
            busy == Busy.Connecting && base.action == HeroAction.Connect -> ViewTexts.CONNECTING
            busy == Busy.Disconnecting && base.action == HeroAction.Disconnect -> ViewTexts.DISCONNECTING
            busy == Busy.Importing && base.action == HeroAction.Import -> ViewTexts.IMPORTING
            else -> null
        }
        return base.copy(actionLabel = busyLabel ?: base.actionLabel, actionEnabled = busy == Busy.None, actionBusy = busyLabel != null)
    }
    fun message(snapshot: TunnelSnapshot, local: String?): MessageLine? = when {
        local != null -> MessageLine(local, TextTone.Bad)
        snapshot.state == ConnectionState.Connected && snapshot.hint != null -> MessageLine(snapshot.hint, if (snapshot.exit == ExitStatus.Mismatch) TextTone.Bad else TextTone.Warn)
        snapshot.state == ConnectionState.Disconnected && snapshot.message != null -> MessageLine(snapshot.message, TextTone.Bad)
        else -> null
    }
    fun exitRow(snapshot: TunnelSnapshot): StatusRow {
        val tile: TileSpec
        val value: String
        val mono: String?
        val tone: TextTone
        if (snapshot.state != ConnectionState.Connected) {
            tile = TileSpec(Tone.N, Glyph.Ring)
            value = ViewTexts.PENDING
            mono = null
            tone = TextTone.Plain
        } else when (snapshot.exit) {
            ExitStatus.Unchecked, ExitStatus.Checking -> {
                tile = TileSpec(Tone.Info, Glyph.Dots)
                value = ViewTexts.CHECKING
                mono = null
                tone = TextTone.Plain
            }
            ExitStatus.Verified -> {
                tile = TileSpec(Tone.Ok, Glyph.Check)
                value = ViewTexts.VERIFIED
                mono = snapshot.exitIp
                tone = TextTone.Plain
            }
            ExitStatus.Mismatch -> {
                tile = TileSpec(Tone.Bad, Glyph.Bang)
                value = ViewTexts.MISMATCH
                mono = snapshot.exitIp
                tone = TextTone.Bad
            }
            ExitStatus.Unverifiable -> {
                tile = TileSpec(Tone.Warn, Glyph.Ask)
                value = ViewTexts.UNVERIFIABLE
                mono = null
                tone = TextTone.Warn
            }
        }
        return StatusRow(tile, ViewTexts.EXIT, mono, value, null, tone)
    }
    fun pairingRow(pairing: PairingStatus, zone: ZoneId): StatusRow = when (pairing) {
        PairingStatus.None -> StatusRow(TileSpec(Tone.N, Glyph.Ring), ViewTexts.PAIRING, null, ViewTexts.NOT_IMPORTED, null, TextTone.Plain)
        PairingStatus.Unreadable -> StatusRow(TileSpec(Tone.Bad, Glyph.Bang), ViewTexts.PAIRING, null, ViewTexts.UNREADABLE, null, TextTone.Bad)
        is PairingStatus.Ready -> {
            val label = ExportTime.pairingLabel(pairing.deviceName, pairing.exportedAt, zone)
            val tile = if (pairing.warning == null) TileSpec(Tone.Ok, Glyph.Check) else TileSpec(Tone.Warn, Glyph.Ask)
            StatusRow(tile, ViewTexts.PAIRING, null, label.primary, label.secondary, TextTone.Plain)
        }
    }
    fun modeBadge(pairing: PairingStatus): String = if (pairing is PairingStatus.Ready) ViewTexts.PERSONAL else ViewTexts.UNCONFIGURED
}
