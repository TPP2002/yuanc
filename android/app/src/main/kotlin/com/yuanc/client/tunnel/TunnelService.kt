package com.yuanc.client.tunnel

import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.yuanc.client.core.logging.RedactingLog
import com.yuanc.client.core.render.AndroidConfigRenderer
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.storage.StoredPairingUnreadableException
import com.yuanc.client.core.tunnel.TunSlot
import com.yuanc.client.core.tunnel.TunnelSnapshot
import com.yuanc.client.core.tunnel.TunnelTexts
import com.yuanc.client.ipc.TunnelContract
import com.yuanc.client.pairing.PairingRepository
import java.util.concurrent.Executors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class TunnelService : VpnService() {
    private val executor = Executors.newSingleThreadExecutor()
    private val scope = CoroutineScope(SupervisorJob() + executor.asCoroutineDispatcher())
    private val tunSlot = TunSlot<ParcelFileDescriptor>()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val monitor by lazy { DefaultNetworkMonitor(connectivity) }
    private val notification by lazy { TunnelNotification(this) }
    private val log = RedactingLog(LogcatSink)
    private var kernel: KernelHost? = null
    private var exitChecker: ExitChecker? = null
    @Volatile private var foreground = false

    override fun onCreate() {
        super.onCreate()
        KernelHost.deleteConfigSnapshot(this)
        TunnelStatusHub.onDisconnect = { scope.launch { stop(false) } }
    }

    override fun onBind(intent: Intent): IBinder? = when (intent.action) {
        SERVICE_INTERFACE -> super.onBind(intent)
        TunnelContract.ACTION_BIND -> TunnelStatusHub.binder
        else -> null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == TunnelContract.ACTION_STOP) {
            scope.launch { stop(false) }
            return START_NOT_STICKY
        }
        val busy = TunnelStatusHub.snapshot.value.state in listOf(ConnectionState.Connecting, ConnectionState.Connected)
        if (!busy) publish(TunnelSnapshot(state = ConnectionState.Connecting))
        try {
            startForeground(TunnelNotification.ID, notification.build(TunnelStatusHub.snapshot.value))
            foreground = true
        } catch (error: SecurityException) {
            val message = if (prepare(this) != null) TunnelTexts.VPN_TAKEN else TunnelTexts.START_FAILED
            scope.launch { fail(message) }
            return START_NOT_STICKY
        } catch (error: IllegalStateException) {
            val message = if (prepare(this) != null) TunnelTexts.VPN_TAKEN else TunnelTexts.START_FAILED
            scope.launch { fail(message) }
            return START_NOT_STICKY
        }
        if (!busy) {
            log.write(if (intent?.getBooleanExtra(TunnelContract.EXTRA_USER_START, false) == true) "启动来源：用户" else "启动来源：系统")
            scope.launch { connect() }
        }
        return START_NOT_STICKY
    }

    private suspend fun connect() {
        if (prepare(this) != null) {
            fail(TunnelTexts.VPN_TAKEN)
            return
        }
        val pairing = try {
            PairingRepository(this).load()
        } catch (error: StoredPairingUnreadableException) {
            fail(checkNotNull(error.message))
            return
        }
        if (pairing == null) {
            fail(TunnelTexts.NO_PAIRING)
            return
        }
        pairing.registerSecrets(log)
        log.registerSecret(pairing.node.host)
        val config = AndroidConfigRenderer.renderText(pairing.node)
        try {
            monitor.start()
            val host = KernelHost(this, LibboxPlatform(this, connectivity, monitor, tunSlot, log), log,
                onStopRequested = { scope.launch { stop(false) } },
                onReloadRequested = { scope.launch {
                    try {
                        kernel?.reload()
                    } catch (error: CancellationException) {
                        throw error
                    } catch (_: Exception) {
                        fail(TunnelTexts.START_FAILED)
                    }
                } },
            )
            kernel = host
            host.start(config)
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            log.write("内核启动失败：${error.javaClass.simpleName}：${error.message}")
            fail(TunnelTexts.START_FAILED)
            return
        }
        publish(TunnelSnapshot(state = ConnectionState.Connected))
        exitChecker = ExitChecker(scope, pairing.node.host, ExitProbe(connectivity)::probe, log) { status, hint, address ->
            val current = TunnelStatusHub.snapshot.value
            if (current.state == ConnectionState.Connected) publish(current.copy(exit = status, hint = hint, exitIp = address))
        }
        exitChecker?.start()
    }

    private fun teardown() {
        exitChecker?.stop()
        exitChecker = null
        runCatching { kernel?.stop() }
        kernel = null
        tunSlot.release()
        monitor.stop()
    }

    private fun stop(revoked: Boolean) {
        teardown()
        publish(TunnelSnapshot(state = ConnectionState.Disconnected, message = if (revoked) TunnelTexts.REVOKED else null))
        foreground = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun fail(message: String) {
        teardown()
        publish(TunnelSnapshot(state = ConnectionState.NeedsManual, message = message))
        foreground = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun publish(snapshot: TunnelSnapshot) {
        TunnelStatusHub.publish(snapshot)
        if (foreground && snapshot.state in listOf(ConnectionState.Connecting, ConnectionState.Connected, ConnectionState.Reconnecting)) {
            try {
                startForeground(TunnelNotification.ID, notification.build(snapshot))
            } catch (error: Exception) {
                log.write("更新通知失败：${error.javaClass.simpleName}")
            }
        }
    }

    override fun onRevoke() {
        scope.launch { stop(true) }
    }

    override fun onDestroy() {
        TunnelStatusHub.onDisconnect = null
        executor.execute {
            if (kernel != null || tunSlot.current != null) {
                teardown()
                TunnelStatusHub.publish(TunnelSnapshot(state = ConnectionState.Disconnected, message = TunnelTexts.INTERRUPTED))
            }
        }
        scope.cancel()
        executor.shutdown()
        super.onDestroy()
    }
}
