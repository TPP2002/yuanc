package com.yuanc.client

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.ActivityNotFoundException
import android.content.pm.PackageManager
import android.net.VpnService
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.protection.ProtectionReading
import com.yuanc.client.core.protection.ProtectionStore
import com.yuanc.client.core.storage.ConnectIntentStore
import com.yuanc.client.core.ui.ConnectionView
import com.yuanc.client.core.tunnel.TunnelTexts
import com.yuanc.client.core.ui.Busy
import com.yuanc.client.core.ui.HeroAction
import com.yuanc.client.ipc.TunnelClient
import com.yuanc.client.ipc.TunnelContract
import com.yuanc.client.pairing.PairingRepository
import com.yuanc.client.ui.AppModel
import com.yuanc.client.ui.AppScreen
import com.yuanc.client.ui.PreviewIntent
import com.yuanc.client.ui.PreviewState
import com.yuanc.client.ui.ProtectionUi
import com.yuanc.client.ui.ProtectionAction
import com.yuanc.client.ui.YcTheme
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var tunnelClient: TunnelClient? = null
    private var model: AppModel? = null
    private var preview: PreviewState? = null
    private var connectMessage by mutableStateOf<String?>(null)
    private var connecting by mutableStateOf(false)
    private var disconnecting by mutableStateOf(false)
    private var connectOrigin: ConnectionState? = null
    private var disconnectOrigin: ConnectionState? = null
    private var connectTimer: Job? = null
    private var disconnectTimer: Job? = null
    private var lastProtection by mutableStateOf<ProtectionReading?>(null)
    private var guide by mutableStateOf(false)
    private var guideLoaded by mutableStateOf(false)
    private var guideSeen by mutableStateOf(false)
    private var batteryIgnored by mutableStateOf(false)
    private var disconnectDialog by mutableStateOf(false)
    private val guideFile get() = File(filesDir, "ui/guide_seen")
    private val notificationLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { requestVpn() }
    private val vpnLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) startTunnel() else {
            connecting = false
            connectMessage = TunnelTexts.VPN_DENIED
        }
    }
    private val picker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch { model?.importFile(contentResolver, uri) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        preview = PreviewIntent.read(intent)
        enableEdgeToEdge()
        val sample = preview
        if (sample == null) {
            tunnelClient = TunnelClient(applicationContext)
            tunnelClient?.onUnexpectedDeath = { startRecoverIfWanted() }
            model = AppModel(PairingRepository(applicationContext))
            scope.launch { model?.load() }
            scope.launch {
                val saved = withContext(Dispatchers.IO) { ProtectionStore(File(filesDir, "protection")).load() }
                lastProtection = tunnelClient?.snapshot?.value?.protection ?: saved
                guideSeen = withContext(Dispatchers.IO) { guideFile.exists() }
                guideLoaded = true
            }
            consumeDisconnectIntent(intent)
        }
        setContent {
            YcTheme {
                if (sample != null) {
                    AppScreen(sample.snapshot, sample.pairing, true, sample.busy, sample.local, null, null, sample, {}, {},
                        ProtectionUi(sample.last, sample.guide, sample.batteryIgnored, sample.disconnectDialog), {})
                } else {
                    val client = checkNotNull(tunnelClient)
                    val app = checkNotNull(model)
                    val snapshot by client.snapshot.collectAsState()
                    LaunchedEffect(snapshot, guideLoaded) {
                        snapshot.protection?.let { lastProtection = it }
                        if (guideLoaded && !guideSeen && snapshot.state == ConnectionState.Connected) guide = true
                    }
                    LaunchedEffect(snapshot.state) {
                        if (connecting && snapshot.state != connectOrigin) {
                            connecting = false
                            connectTimer?.cancel()
                        }
                        if (disconnecting && snapshot.state != disconnectOrigin) {
                            disconnecting = false
                            disconnectTimer?.cancel()
                        }
                    }
                    val busy = when {
                        app.importing -> Busy.Importing
                        disconnecting -> Busy.Disconnecting
                        connecting -> Busy.Connecting
                        else -> Busy.None
                    }
                    AppScreen(snapshot, app.pairing, app.loaded, busy, connectMessage ?: app.importError, app.importError, app.clearError, null, { action ->
                        when (action) {
                            HeroAction.Import -> picker.launch(arrayOf("*/*"))
                            HeroAction.Connect -> connect()
                            HeroAction.Disconnect -> requestDisconnect()
                        }
                    }, { scope.launch { app.clear() } }, ProtectionUi(lastProtection, guide, batteryIgnored, disconnectDialog), ::protectionAction)
                }
            }
        }
    }
    override fun onStart() {
        super.onStart()
        tunnelClient?.bind()
        startRecoverIfWanted()
    }
    override fun onResume() {
        super.onResume()
        if (preview == null) {
            batteryIgnored = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)
            tunnelClient?.refreshProtection()
        }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (preview == null) consumeDisconnectIntent(intent)
    }
    override fun onStop() {
        tunnelClient?.unbind()
        super.onStop()
    }
    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
    private fun connect() {
        connectMessage = null
        connectOrigin = tunnelClient?.snapshot?.value?.state
        connecting = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else requestVpn()
    }
    private fun requestVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnLauncher.launch(intent) else startTunnel()
    }
    private fun startTunnel() {
        val intent = Intent().setComponent(TunnelContract.component(this)).putExtra(TunnelContract.EXTRA_USER_START, true)
        try {
            ContextCompat.startForegroundService(this, intent)
            connectTimer?.cancel()
            connectTimer = scope.launch {
                delay(10000)
                connecting = false
            }
        } catch (_: IllegalStateException) {
            connecting = false
            connectMessage = TunnelTexts.START_FAILED
        } catch (_: SecurityException) {
            connecting = false
            connectMessage = TunnelTexts.START_FAILED
        }
    }
    private fun disconnect() {
        disconnectOrigin = tunnelClient?.snapshot?.value?.state
        disconnecting = true
        connectMessage = null
        tunnelClient?.disconnect()
        disconnectTimer?.cancel()
        disconnectTimer = scope.launch {
            delay(5000)
            disconnecting = false
        }
    }
    private fun requestDisconnect() {
        val snapshot = tunnelClient?.snapshot?.value ?: return
        if (ConnectionView.confirmDisconnect(snapshot)) disconnectDialog = true else disconnect()
    }
    private fun consumeDisconnectIntent(intent: Intent) {
        if (intent.getBooleanExtra(TunnelContract.EXTRA_CONFIRM_DISCONNECT, false)) {
            disconnectDialog = true
            intent.removeExtra(TunnelContract.EXTRA_CONFIRM_DISCONNECT)
        }
    }
    private fun startRecoverIfWanted() {
        if (preview != null || !ConnectIntentStore(File(filesDir, "session")).wanted) return
        try {
            ContextCompat.startForegroundService(this, Intent().setComponent(TunnelContract.component(this)).putExtra(TunnelContract.EXTRA_RECOVER, true))
        } catch (_: IllegalStateException) {
        } catch (_: SecurityException) {
        }
    }
    private fun protectionAction(action: ProtectionAction) {
        when (action) {
            ProtectionAction.OpenVpnSettings -> openSettings(listOf(Intent(Settings.ACTION_VPN_SETTINGS), Intent(Settings.ACTION_WIRELESS_SETTINGS), Intent(Settings.ACTION_SETTINGS)))
            ProtectionAction.OpenBatterySettings -> openSettings(listOf(
                Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")),
                Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS), Intent(Settings.ACTION_SETTINGS)))
            ProtectionAction.OpenAppDetails -> openSettings(listOf(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")), Intent(Settings.ACTION_SETTINGS)))
            ProtectionAction.GuideDone -> {
                guideSeen = true
                guide = false
                scope.launch(Dispatchers.IO) {
                    guideFile.parentFile?.mkdirs()
                    guideFile.writeText("")
                }
            }
            ProtectionAction.ConfirmDisconnect -> { disconnectDialog = false; disconnect() }
            ProtectionAction.CancelDisconnect -> disconnectDialog = false
        }
    }
    private fun openSettings(intents: List<Intent>) {
        for (target in intents) {
            try {
                startActivity(target)
                return
            } catch (_: ActivityNotFoundException) {
            }
        }
    }
}
