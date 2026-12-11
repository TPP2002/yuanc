package com.yuanc.client

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.yuanc.client.core.storage.ConnectIntentStore
import com.yuanc.client.ipc.TunnelContract
import java.io.File

class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED || !ConnectIntentStore(File(context.filesDir, "session")).wanted) return
        try {
            ContextCompat.startForegroundService(context, Intent().setComponent(TunnelContract.component(context)).putExtra(TunnelContract.EXTRA_RECOVER, true))
        } catch (_: IllegalStateException) {
        } catch (_: SecurityException) {
        }
    }
}
