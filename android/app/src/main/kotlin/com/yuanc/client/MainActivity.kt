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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.yuanc.client.core.tunnel.TunnelTexts
import com.yuanc.client.ipc.TunnelClient
import com.yuanc.client.ipc.TunnelContract
import com.yuanc.client.pairing.PairingRepository
import com.yuanc.client.ui.HomeScreen
import com.yuanc.client.ui.YcTheme

class MainActivity : ComponentActivity() {
    private lateinit var tunnelClient: TunnelClient
    private var connectMessage by mutableStateOf<String?>(null)
    private val notificationLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { requestVpn() }
    private val vpnLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) startTunnel() else connectMessage = TunnelTexts.VPN_DENIED
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        tunnelClient = TunnelClient(applicationContext)
        enableEdgeToEdge()
        val repository = PairingRepository(applicationContext)
        setContent {
            val snapshot by tunnelClient.snapshot.collectAsState()
            YcTheme { HomeScreen(repository, snapshot, connectMessage, ::connect, tunnelClient::disconnect) }
        }
    }

    override fun onStart() {
        super.onStart()
        tunnelClient.bind()
    }

    override fun onStop() {
        tunnelClient.unbind()
        super.onStop()
    }

    private fun connect() {
        connectMessage = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            requestVpn()
        }
    }

    private fun requestVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnLauncher.launch(intent) else startTunnel()
    }

    private fun startTunnel() {
        val intent = Intent().setComponent(TunnelContract.component(this)).putExtra(TunnelContract.EXTRA_USER_START, true)
        ContextCompat.startForegroundService(this, intent)
    }
}
