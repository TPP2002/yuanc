package com.yuanc.client

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.yuanc.client.pairing.PairingRepository
import com.yuanc.client.ui.HomeScreen
import com.yuanc.client.ui.YcTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val repository = PairingRepository(applicationContext)
        setContent { YcTheme { HomeScreen(repository) } }
    }
}
