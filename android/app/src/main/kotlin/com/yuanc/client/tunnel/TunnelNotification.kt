package com.yuanc.client.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ComponentName
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.yuanc.client.R
import com.yuanc.client.MainActivity
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.tunnel.TunnelTexts
import com.yuanc.client.ipc.TunnelContract

class TunnelNotification(private val service: Service) {
    companion object {
        const val ID = 1
        private const val CHANNEL = "tunnel"
    }
    private var created = false
    fun build(snapshot: TunnelSnapshot): Notification {
        if (!created) {
            val manager = service.getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(NotificationChannel(CHANNEL, TunnelTexts.NOTIFICATION_CHANNEL, NotificationManager.IMPORTANCE_LOW))
            created = true
        }
        val builder = NotificationCompat.Builder(service, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentTitle(TunnelTexts.NOTIFICATION_TITLE)
            .setContentText(TunnelTexts.notificationText(snapshot))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        service.packageManager.getLaunchIntentForPackage(service.packageName)?.let {
            builder.setContentIntent(PendingIntent.getActivity(service, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        }
        if (snapshot.guarding || snapshot.state in listOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)) {
            val pending = if (snapshot.protection?.lockdown == true) {
                val confirm = Intent(service, MainActivity::class.java)
                    .putExtra(TunnelContract.EXTRA_CONFIRM_DISCONNECT, true)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                PendingIntent.getActivity(service, 1, confirm, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            } else {
                val stop = Intent(TunnelContract.ACTION_STOP).setComponent(ComponentName(service, TunnelService::class.java))
                PendingIntent.getService(service, 0, stop, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            }
            builder.addAction(0, TunnelTexts.NOTIFICATION_DISCONNECT, pending)
        }
        return builder.build()
    }

    fun alert(text: String?) {
        val manager = service.getSystemService(NotificationManager::class.java)
        if (text == null) {
            manager.cancel(2)
            return
        }
        manager.createNotificationChannel(NotificationChannel("alerts", TunnelTexts.ALERT_CHANNEL, NotificationManager.IMPORTANCE_HIGH))
        val open = Intent(service, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val pending = PendingIntent.getActivity(service, 2, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        manager.notify(2, NotificationCompat.Builder(service, "alerts")
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentTitle(TunnelTexts.NOTIFICATION_TITLE)
            .setContentText(text)
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build())
    }
}
