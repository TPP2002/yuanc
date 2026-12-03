/* 移植自 SagerNet/sing-box-for-android 的 app/src/main/java/io/nekohasekai/sfa/bg/DefaultNetworkMonitor.kt 与 DefaultNetworkListener.kt(提交 f8d8723),GPL-3.0-or-later
 * Copyright (C) 2019 by Max Lv <max.c.lv@gmail.com>
 * Copyright (C) 2019 by Mygod Studio <contact-shadowsocks-android@mygod.be>
 */
package com.yuanc.client.tunnel

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import io.nekohasekai.libbox.InterfaceUpdateListener
import java.net.NetworkInterface

class DefaultNetworkMonitor(private val connectivity: ConnectivityManager) {
    private val lock = Any()
    private var listener: InterfaceUpdateListener? = null
    private var network: Network? = null
    val defaultNetwork: Network? get() = synchronized(lock) { network }
    private var thread: HandlerThread? = null
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = update(network)
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (defaultNetwork == network) update(network)
        }
        override fun onLost(network: Network) {
            if (defaultNetwork == network) update(null)
        }
    }

    suspend fun start() {
        val worker = HandlerThread("network-callback")
        worker.start()
        thread = worker
        synchronized(lock) { network = connectivity.activeNetwork }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            connectivity.registerBestMatchingNetworkCallback(request, callback, Handler(worker.looper))
        } else {
            connectivity.requestNetwork(request, callback, Handler(worker.looper))
        }
    }

    fun stop() {
        if (thread == null) return
        runCatching { connectivity.unregisterNetworkCallback(callback) }
        thread?.quitSafely()
        thread = null
        synchronized(lock) {
            network = null
            listener = null
        }
    }

    fun setListener(listener: InterfaceUpdateListener?) {
        val current = synchronized(lock) {
            this.listener = listener
            network
        }
        notifyListener(listener, current)
    }

    private fun update(next: Network?) {
        val target = synchronized(lock) {
            network = next
            listener
        }
        notifyListener(target, next)
    }

    private fun notifyListener(target: InterfaceUpdateListener?, current: Network?) {
        if (target == null) return
        if (current == null) {
            target.updateDefaultInterface("", -1, false, false)
            return
        }
        repeat(10) {
            val name = connectivity.getLinkProperties(current)?.interfaceName
            val index = runCatching { NetworkInterface.getByName(name)?.index }.getOrNull()
            if (name != null && index != null) {
                target.updateDefaultInterface(name, index, false, false)
                return
            }
            Thread.sleep(100)
        }
    }
}
