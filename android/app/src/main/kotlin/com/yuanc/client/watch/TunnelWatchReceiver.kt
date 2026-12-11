package com.yuanc.client.watch

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.yuanc.client.core.storage.ConnectIntentStore
import com.yuanc.client.core.tunnel.TunnelTexts
import com.yuanc.client.ipc.AlertNotifier
import com.yuanc.client.ipc.TunnelContract
import java.io.File

class TunnelWatchReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != TunnelContract.ACTION_WATCH) return
        if (!ConnectIntentStore(File(context.filesDir, "session")).wanted) return
        if (TunnelContract.serviceRunning(context)) return
        try {
            ContextCompat.startForegroundService(context, Intent().setComponent(TunnelContract.component(context)).putExtra(TunnelContract.EXTRA_RECOVER, true))
        } catch (_: IllegalStateException) {
            AlertNotifier.show(context, TunnelTexts.ALERT_INTERRUPTED)
        } catch (_: SecurityException) {
            AlertNotifier.show(context, TunnelTexts.ALERT_INTERRUPTED)
        }
    }
}
