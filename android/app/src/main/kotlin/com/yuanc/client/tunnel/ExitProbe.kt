package com.yuanc.client.tunnel

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Process
import com.yuanc.client.core.exit.ExitProbeResult
import com.yuanc.client.core.exit.ExitTrace
import java.io.ByteArrayOutputStream
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class ExitProbe(private val connectivity: ConnectivityManager) {
    suspend fun probe(): ExitProbeResult? = withContext(Dispatchers.IO) {
        try {
            val network = connectivity.allNetworks.firstOrNull {
                val capabilities = connectivity.getNetworkCapabilities(it)
                capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && capabilities.ownerUid == Process.myUid()
            } ?: return@withContext null
            val connection = network.openConnection(URL("https://1.1.1.1/cdn-cgi/trace")) as HttpsURLConnection
            try {
                connection.connectTimeout = 5000
                connection.readTimeout = 5000
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                if (connection.responseCode != 200) return@withContext null
                val bytes = connection.inputStream.use { input ->
                    val output = ByteArrayOutputStream()
                    val buffer = ByteArray(4096)
                    while (output.size() <= 65536) {
                        val count = input.read(buffer, 0, minOf(buffer.size, 65537 - output.size()))
                        if (count < 0) break
                        output.write(buffer, 0, count)
                    }
                    output.toByteArray()
                }
                if (bytes.size > 65536) return@withContext null
                ExitTrace.parse(bytes.toString(Charsets.UTF_8))
            } finally {
                connection.disconnect()
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            null
        }
    }
}
