package com.yuanc.client.tunnel

import android.app.AlarmManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.yuanc.client.BuildConfig
import com.yuanc.client.core.logging.RedactingLog
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.protection.ProtectionStore
import com.yuanc.client.core.render.AndroidConfigRenderer
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.storage.ConnectIntentStore
import com.yuanc.client.core.tunnel.*
import com.yuanc.client.ipc.TunnelContract
import com.yuanc.client.pairing.PairingRepository
import java.io.File
import java.time.Instant
import java.util.concurrent.Executors
import kotlinx.coroutines.*

class TunnelService : VpnService(), TunnelPort {
    companion object {
        const val PROTECTION_INTERVAL_MS = 60_000L
        const val WATCH_DELAY_MS = 90_000L
        const val WATCH_INTERVAL_MS = 30_000L
    }
    private val executor = Executors.newSingleThreadExecutor()
    private val scope = CoroutineScope(SupervisorJob() + executor.asCoroutineDispatcher())
    private val tunSlot = TunSlot<ParcelFileDescriptor>()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val alarm by lazy { getSystemService(AlarmManager::class.java) }
    private val monitor by lazy { DefaultNetworkMonitor(connectivity) }
    private val notification by lazy { TunnelNotification(this) }
    private val connectIntent by lazy { ConnectIntentStore(File(filesDir, "session")) }
    private val session by lazy {
        TunnelSession(this, connectIntent, RecoveryLedger(File(filesDir, "session"), System::currentTimeMillis), ProtectionStore(File(filesDir, "protection")))
    }
    private val log = RedactingLog(LogcatSink)
    private var kernel: KernelHost? = null
    private var exitChecker: ExitChecker? = null
    private var nodeHost: String? = null
    private var monitorStarted = false
    private var protectionJob: Job? = null
    private var watchJob: Job? = null
    private var debugFailures = 0
    @Volatile private var foreground = false

    override fun onCreate() {
        super.onCreate()
        KernelHost.deleteConfigSnapshot(this)
        TunnelStatusHub.onDisconnect = { scope.launch { session.userDisconnect() } }
        TunnelStatusHub.onRefresh = { scope.launch { readProtection() } }
        if (BuildConfig.DEBUG) TunnelStatusHub.debug = object : DebugControl {
            override fun kernelDown() { scope.launch { session.kernelDown() } }
            override fun failNextStarts(count: Int) { scope.launch { debugFailures = count } }
        }
    }

    override fun onBind(intent: Intent): IBinder? = when (intent.action) {
        SERVICE_INTERFACE -> super.onBind(intent)
        TunnelContract.ACTION_BIND -> TunnelStatusHub.binder
        else -> null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == TunnelContract.ACTION_STOP) {
            scope.launch { session.userDisconnect() }
            return START_NOT_STICKY
        }
        if (intent == null && !connectIntent.wanted) {
            stopSelf()
            return START_NOT_STICKY
        }
        val origin = when {
            intent == null -> StartOrigin.Recovery
            intent.getBooleanExtra(TunnelContract.EXTRA_USER_START, false) -> StartOrigin.User
            intent.getBooleanExtra(TunnelContract.EXTRA_RECOVER, false) -> StartOrigin.Recovery
            else -> StartOrigin.System
        }
        log.write(when (origin) {
            StartOrigin.User -> "启动来源：用户"
            StartOrigin.System -> "启动来源：系统"
            StartOrigin.Recovery -> "启动来源：恢复"
        })
        try {
            startForeground(TunnelNotification.ID, notification.build(TunnelStatusHub.snapshot.value))
            foreground = true
        } catch (_: SecurityException) {
            foregroundFailed(origin)
            return START_NOT_STICKY
        } catch (_: IllegalStateException) {
            foregroundFailed(origin)
            return START_NOT_STICKY
        }
        startWatch()
        scope.launch { session.start(origin) }
        return START_STICKY
    }

    private fun startWatch() {
        if (watchJob != null) return
        watchJob = scope.launch {
            while (true) {
                alarm.set(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + WATCH_DELAY_MS, TunnelContract.watchPending(this@TunnelService))
                delay(WATCH_INTERVAL_MS)
            }
        }
    }

    private fun stopWatch() {
        watchJob?.cancel()
        watchJob = null
        try {
            alarm.cancel(TunnelContract.watchPending(this))
        } catch (_: Exception) {
        }
    }

    private fun foregroundFailed(origin: StartOrigin) {
        stopWatch()
        scope.launch {
            session.destroyed()
            connectIntent.set(false)
            if (origin == StartOrigin.User) {
                publish(TunnelSnapshot(state = ConnectionState.NeedsManual, message = if (prepare(this@TunnelService) != null) TunnelTexts.VPN_TAKEN else TunnelTexts.START_FAILED))
            } else {
                alert(TunnelTexts.ALERT_INTERRUPTED)
                publish(TunnelSnapshot(message = TunnelTexts.INTERRUPTED))
            }
            stopSelf()
        }
    }

    override fun vpnPermitted(): Boolean = prepare(this) == null
    override fun loadConfig(): String? {
        val pairing = PairingRepository(this).load() ?: return null
        pairing.registerSecrets(log)
        log.registerSecret(pairing.node.host)
        nodeHost = pairing.node.host
        return AndroidConfigRenderer.renderText(pairing.node)
    }

    override fun startKernel(config: String) {
        if (debugFailures > 0) {
            debugFailures--
            throw IllegalStateException()
        }
        try {
            if (!monitorStarted) {
                monitor.start()
                monitorStarted = true
            }
            val host = KernelHost(this, LibboxPlatform(this, connectivity, monitor, tunSlot, log), log,
                onStopRequested = { scope.launch { session.kernelDown() } },
                onReloadRequested = { scope.launch {
                    try {
                        kernel?.reload()
                    } catch (error: CancellationException) {
                        throw error
                    } catch (_: Exception) {
                        session.kernelDown()
                    }
                } },
            )
            kernel = host
            host.start(config)
        } catch (error: Exception) {
            log.write("内核启动失败：${error.javaClass.simpleName}：${error.message}")
            throw error
        }
    }

    override fun stopKernel() {
        runCatching { kernel?.stop() }
        kernel = null
    }
    override fun tunHeld(): Boolean = tunSlot.current != null
    override fun releaseTun() {
        tunSlot.release()
        monitor.stop()
        monitorStarted = false
        protectionJob?.cancel()
        protectionJob = null
    }
    override fun schedule(delayMs: Long, action: () -> Unit): () -> Unit {
        val job = scope.launch { delay(delayMs); action() }
        return { job.cancel() }
    }

    override fun publish(snapshot: TunnelSnapshot) {
        val previous = TunnelStatusHub.snapshot.value
        TunnelStatusHub.publish(snapshot)
        if (foreground) {
            try {
                startForeground(TunnelNotification.ID, notification.build(snapshot))
            } catch (error: Exception) {
                log.write("更新通知失败：${error.javaClass.simpleName}")
            }
        }
        if (snapshot.state == ConnectionState.Connected && previous.state != ConnectionState.Connected) {
            exitChecker = ExitChecker(scope, checkNotNull(nodeHost), ExitProbe(connectivity)::probe, log) { status, hint, ip ->
                session.exitUpdate(status, hint, ip)
            }.also { it.start() }
            if (protectionJob == null) protectionJob = scope.launch {
                while (tunHeld()) {
                    readProtection()
                    delay(PROTECTION_INTERVAL_MS)
                }
            }
        } else if (snapshot.state != ConnectionState.Connected) {
            exitChecker?.stop()
            exitChecker = null
        }
    }

    private fun readProtection() {
        if (tunHeld()) session.protectionRead(ProtectionReading(isAlwaysOn(), isLockdownEnabled(), Instant.now().toString()))
    }
    override fun alert(text: String?) = notification.alert(text)
    override fun finish() {
        stopWatch()
        foreground = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }
    override fun onRevoke() { scope.launch { session.revoked() } }
    override fun onDestroy() {
        TunnelStatusHub.onDisconnect = null
        TunnelStatusHub.onRefresh = null
        TunnelStatusHub.debug = null
        stopWatch()
        executor.execute {
            session.destroyed()
            scope.cancel()
        }
        executor.shutdown()
        super.onDestroy()
    }
}
