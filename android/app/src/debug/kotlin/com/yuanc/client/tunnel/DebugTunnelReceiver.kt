package com.yuanc.client.tunnel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * adb shell am broadcast -a com.yuanc.client.debug.KERNEL_DOWN -p com.yuanc.client
 * adb shell am broadcast -a com.yuanc.client.debug.FAIL_STARTS --ei count 7 -p com.yuanc.client
 */
class DebugTunnelReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            "com.yuanc.client.debug.KERNEL_DOWN" -> TunnelStatusHub.debug?.kernelDown()
            "com.yuanc.client.debug.FAIL_STARTS" -> TunnelStatusHub.debug?.failNextStarts(intent.getIntExtra("count", 1))
        }
    }
}
