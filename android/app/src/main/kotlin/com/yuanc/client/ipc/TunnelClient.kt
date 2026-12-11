package com.yuanc.client.ipc

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.RemoteException
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.storage.ConnectIntentStore
import java.io.File
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.tunnel.TunnelTexts
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

class TunnelClient(private val context: Context) : ServiceConnection {
    companion object {
        const val RECOVERY_WATCHDOG_MS = 20_000L
        const val REBIND_INTERVAL_MS = 2_000L
    }
    var onUnexpectedDeath: (() -> Unit)? = null
    private val main = Handler(Looper.getMainLooper())
    private val state = MutableStateFlow(TunnelSnapshot())
    val snapshot: StateFlow<TunnelSnapshot> = state
    private var service: ITunnel? = null
    private var bound = false
    private var recoveryWatchdog: Runnable? = null
    private var rebinder: Runnable? = null
    private val callback = object : ITunnelCallback.Stub() {
        override fun onSnapshot(json: String) {
            main.post { runCatching { TunnelSnapshot.decode(json) }.getOrNull()?.let { state.value = it } }
        }
    }
    private val death = object : IBinder.DeathRecipient {
        override fun binderDied() {
            main.post { died() }
        }
    }

    private fun active() = state.value.guarding || state.value.state in listOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)

    fun bind() {
        if (bound) return
        if (active()) state.value = TunnelSnapshot()
        bound = context.bindService(bindIntent(), this, 0)
    }

    private fun bindIntent(): Intent = Intent(TunnelContract.ACTION_BIND).setComponent(TunnelContract.component(context))

    private fun rebindNow() {
        try {
            context.unbindService(this)
        } catch (_: IllegalArgumentException) {
        }
        bound = context.bindService(bindIntent(), this, 0)
    }

    private fun startRebinding() {
        if (rebinder != null) return
        val runnable = object : Runnable {
            override fun run() {
                if (service != null || !bound) {
                    rebinder = null
                    return
                }
                rebindNow()
                main.postDelayed(this, REBIND_INTERVAL_MS)
            }
        }
        rebinder = runnable
        main.postDelayed(runnable, REBIND_INTERVAL_MS)
    }

    private fun stopRebinding() {
        rebinder?.let { main.removeCallbacks(it) }
        rebinder = null
    }

    fun unbind() {
        cancelWatchdog()
        stopRebinding()
        if (!bound) return
        try {
            service?.unregister(callback)
        } catch (_: RemoteException) {
        }
        clear()
        try {
            context.unbindService(this)
        } catch (_: IllegalArgumentException) {
        }
        bound = false
    }

    fun disconnect() {
        try {
            service?.disconnect()
        } catch (_: RemoteException) {
        }
    }

    fun refreshProtection() {
        try {
            service?.refreshProtection()
        } catch (_: RemoteException) {
        }
    }

    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
        try {
            val remote = ITunnel.Stub.asInterface(binder)
            service = remote
            binder.linkToDeath(death, 0)
            remote.register(callback)
            state.value = TunnelSnapshot.decode(remote.snapshot())
            cancelWatchdog()
            stopRebinding()
            refreshProtection()
        } catch (_: RemoteException) {
            died()
        }
    }

    private fun clear() {
        try {
            service?.asBinder()?.unlinkToDeath(death, 0)
        } catch (_: Exception) {
        }
        service = null
    }

    private fun died() {
        clear()
        if (!active() || recoveryWatchdog != null) return
        state.value = TunnelSnapshot(state = ConnectionState.Reconnecting, message = TunnelTexts.RECOVERING)
        val timeout = Runnable {
            recoveryWatchdog = null
            if (service != null) return@Runnable
            if (TunnelContract.serviceRunning(context)) {
                startRebinding()
                return@Runnable
            }
            stopRebinding()
            state.value = TunnelSnapshot(message = TunnelTexts.INTERRUPTED)
            ConnectIntentStore(File(context.filesDir, "session")).set(false)
            try {
                context.stopService(Intent().setComponent(TunnelContract.component(context)))
            } catch (_: RuntimeException) {
            }
        }
        recoveryWatchdog = timeout
        main.postDelayed(timeout, RECOVERY_WATCHDOG_MS)
        startRebinding()
        onUnexpectedDeath?.invoke()
    }

    private fun cancelWatchdog() {
        recoveryWatchdog?.let { main.removeCallbacks(it) }
        recoveryWatchdog = null
    }

    override fun onServiceDisconnected(name: ComponentName) = clear()
    override fun onNullBinding(name: ComponentName) = clear()
    override fun onBindingDied(name: ComponentName) {
        clear()
        unbind()
        bind()
    }
}
