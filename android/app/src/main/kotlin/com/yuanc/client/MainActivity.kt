package com.yuanc.client

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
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
import com.yuanc.client.ui.YcTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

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
            model = AppModel(PairingRepository(applicationContext))
            scope.launch { model?.load() }
        }
        setContent {
            YcTheme {
                if (sample != null) {
                    AppScreen(sample.snapshot, sample.pairing, true, sample.busy, sample.local, null, null, sample, {}, {})
                } else {
                    val client = checkNotNull(tunnelClient)
                    val app = checkNotNull(model)
                    val snapshot by client.snapshot.collectAsState()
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
                            HeroAction.Disconnect -> disconnect()
                        }
                    }, { scope.launch { app.clear() } })
                }
            }
        }
    }
    override fun onStart() {
        super.onStart()
        tunnelClient?.bind()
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
        tunnelClient?.disconnect()
        disconnectTimer?.cancel()
        disconnectTimer = scope.launch {
            delay(5000)
            disconnecting = false
        }
    }
}
