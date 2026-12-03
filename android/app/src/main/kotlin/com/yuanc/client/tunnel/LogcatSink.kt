package com.yuanc.client.tunnel

import android.util.Log
import com.yuanc.client.core.logging.LogSink

object LogcatSink : LogSink {
    override fun write(message: String) {
        Log.i("YcTunnel", message)
    }
}
