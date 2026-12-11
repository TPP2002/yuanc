package com.yuanc.client.ipc

import android.app.ActivityManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent

object TunnelContract {
    const val SERVICE_CLASS = "com.yuanc.client.tunnel.TunnelService"
    const val ACTION_BIND = "com.yuanc.client.action.BIND_TUNNEL"
    const val ACTION_STOP = "com.yuanc.client.action.STOP"
    const val ACTION_WATCH = "com.yuanc.client.action.WATCH"
    const val EXTRA_USER_START = "com.yuanc.client.extra.USER_START"
    const val EXTRA_RECOVER = "com.yuanc.client.extra.RECOVER"
    const val EXTRA_CONFIRM_DISCONNECT = "com.yuanc.client.extra.CONFIRM_DISCONNECT"
    private const val WATCH_RECEIVER_CLASS = "com.yuanc.client.watch.TunnelWatchReceiver"
    fun component(context: Context): ComponentName = ComponentName(context.packageName, SERVICE_CLASS)

    @Suppress("DEPRECATION")
    fun serviceRunning(context: Context): Boolean {
        val manager = try {
            context.getSystemService(ActivityManager::class.java)
        } catch (_: Exception) {
            null
        } ?: return false
        return try {
            manager.getRunningServices(Int.MAX_VALUE).any { it.service == component(context) && it.pid != 0 }
        } catch (_: Exception) {
            false
        }
    }

    fun watchPending(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context,
        3,
        Intent(ACTION_WATCH).setComponent(ComponentName(context.packageName, WATCH_RECEIVER_CLASS)),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
}
