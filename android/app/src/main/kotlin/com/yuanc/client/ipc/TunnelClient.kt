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
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.tunnel.TunnelTexts
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

class TunnelClient(private val context: Context) : ServiceConnection {
    private val main = Handler(Looper.getMainLooper())
    private val state = MutableStateFlow(TunnelSnapshot())
    val snapshot: StateFlow<TunnelSnapshot> = state
    private var service: ITunnel? = null
    private var bound = false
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

    private fun active() = state.value.state in listOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)

    fun bind() {
        if (bound) return
        if (active()) state.value = TunnelSnapshot()
        bound = context.bindService(Intent(TunnelContract.ACTION_BIND).setComponent(TunnelContract.component(context)), this, 0)
    }

    fun unbind() {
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

    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
        try {
            val remote = ITunnel.Stub.asInterface(binder)
            service = remote
            binder.linkToDeath(death, 0)
            remote.register(callback)
            state.value = TunnelSnapshot.decode(remote.snapshot())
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
        if (!active()) return
        state.value = TunnelSnapshot(state = ConnectionState.Disconnected, message = TunnelTexts.INTERRUPTED)
        // 隧道进程意外死掉后,系统有时留下前台服务记录,通知一直写着「已连接」;停掉这条记录,通知随之撤下
        try {
            context.stopService(Intent().setComponent(TunnelContract.component(context)))
        } catch (_: RuntimeException) {
        }
    }

    override fun onServiceDisconnected(name: ComponentName) = clear()
    override fun onNullBinding(name: ComponentName) = clear()
    override fun onBindingDied(name: ComponentName) {
        clear()
        unbind()
        bind()
    }
}
