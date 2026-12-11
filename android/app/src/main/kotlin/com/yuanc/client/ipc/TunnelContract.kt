package com.yuanc.client.ipc

import android.content.ComponentName
import android.content.Context

object TunnelContract {
    const val SERVICE_CLASS = "com.yuanc.client.tunnel.TunnelService"
    const val ACTION_BIND = "com.yuanc.client.action.BIND_TUNNEL"
    const val ACTION_STOP = "com.yuanc.client.action.STOP"
    const val EXTRA_USER_START = "com.yuanc.client.extra.USER_START"
    const val EXTRA_RECOVER = "com.yuanc.client.extra.RECOVER"
    const val EXTRA_CONFIRM_DISCONNECT = "com.yuanc.client.extra.CONFIRM_DISCONNECT"
    fun component(context: Context): ComponentName = ComponentName(context.packageName, SERVICE_CLASS)
}
