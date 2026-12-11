package com.yuanc.client.ipc

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.yuanc.client.MainActivity
import com.yuanc.client.R
import com.yuanc.client.core.tunnel.TunnelTexts

object AlertNotifier {
    fun show(context: Context, text: String?) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (text == null) {
            manager.cancel(2)
            return
        }
        manager.createNotificationChannel(NotificationChannel("alerts", TunnelTexts.ALERT_CHANNEL, NotificationManager.IMPORTANCE_HIGH))
        val open = Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val pending = PendingIntent.getActivity(context, 2, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        manager.notify(2, NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentTitle(TunnelTexts.NOTIFICATION_TITLE)
            .setContentText(text)
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build())
    }
}
