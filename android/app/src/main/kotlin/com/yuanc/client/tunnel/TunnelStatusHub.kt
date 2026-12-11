package com.yuanc.client.tunnel

import android.os.RemoteCallbackList
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.ipc.ITunnel
import com.yuanc.client.ipc.ITunnelCallback
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

interface DebugControl {
    fun kernelDown()
    fun failNextStarts(count: Int)
}

object TunnelStatusHub {
    private val state = MutableStateFlow(TunnelSnapshot())
    val snapshot: StateFlow<TunnelSnapshot> = state
    private val callbacks = RemoteCallbackList<ITunnelCallback>()
    @Volatile var onDisconnect: (() -> Unit)? = null
    @Volatile var onRefresh: (() -> Unit)? = null
    @Volatile var debug: DebugControl? = null

    fun publish(next: TunnelSnapshot) {
        synchronized(callbacks) {
            state.value = next
            val json = next.encode()
            val count = callbacks.beginBroadcast()
            try {
                for (index in 0 until count) {
                    try {
                        callbacks.getBroadcastItem(index).onSnapshot(json)
                    } catch (_: Exception) {
                    }
                }
            } finally {
                callbacks.finishBroadcast()
            }
        }
    }

    val binder = object : ITunnel.Stub() {
        override fun snapshot(): String = state.value.encode()
        override fun register(callback: ITunnelCallback) {
            callbacks.register(callback)
        }
        override fun unregister(callback: ITunnelCallback) {
            callbacks.unregister(callback)
        }
        override fun disconnect() {
            onDisconnect?.invoke()
        }
        override fun refreshProtection() {
            onRefresh?.invoke()
        }
    }
}
