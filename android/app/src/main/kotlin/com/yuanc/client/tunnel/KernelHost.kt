package com.yuanc.client.tunnel

import android.content.Context
import com.yuanc.client.BuildConfig
import com.yuanc.client.core.logging.RedactingLog
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.SystemProxyStatus
import java.io.File

class KernelHost(
    private val context: Context,
    private val platform: PlatformInterface,
    private val log: RedactingLog,
    private val onStopRequested: () -> Unit,
    private val onReloadRequested: () -> Unit,
) : CommandServerHandler {
    companion object {
        private val lock = Any()
        private var initialized = false
        fun deleteConfigSnapshot(context: Context) {
            runCatching { File(context.filesDir, "tunnel/configuration.json").delete() }
        }
    }

    private var server: CommandServer? = null
    private var config: String? = null

    private fun initialize() = synchronized(lock) {
        if (!initialized) {
            val base = File(context.filesDir, "tunnel")
            val work = File(base, "work")
            val temp = File(context.cacheDir, "tunnel")
            check(base.mkdirs() || base.isDirectory)
            check(work.mkdirs() || work.isDirectory)
            check(temp.mkdirs() || temp.isDirectory)
            deleteConfigSnapshot(context)
            Libbox.setup(SetupOptions().apply {
                basePath = base.absolutePath
                workingPath = work.absolutePath
                tempPath = temp.absolutePath
                fixAndroidStack = true
                logMaxLines = 3000
                debug = false
                crashReportSource = "tunnel"
                appVersion = BuildConfig.VERSION_CODE.toString()
                appMarketingVersion = BuildConfig.VERSION_NAME
                oomKillerEnabled = false
                powerReportEnabled = false
                platformMetadata = ""
            })
            initialized = true
        }
    }

    fun start(config: String) {
        try {
            initialize()
            val next = CommandServer(this, platform)
            server = next
            next.start()
            next.startOrReloadService(config, OverrideOptions())
            this.config = config
        } catch (error: Exception) {
            runCatching { server?.closeService() }
            runCatching { server?.close() }
            server = null
            throw error
        } finally {
            deleteConfigSnapshot(context)
        }
    }

    fun reload() {
        try {
            val active = checkNotNull(server)
            active.closeService()
            active.startOrReloadService(checkNotNull(config), OverrideOptions())
        } finally {
            deleteConfigSnapshot(context)
        }
    }

    fun stop() {
        runCatching { server?.closeService() }
        runCatching { server?.close() }
        server = null
        config = null
        deleteConfigSnapshot(context)
    }

    override fun serviceStop() = onStopRequested()
    override fun serviceReload() = onReloadRequested()
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
    override fun setSystemProxyEnabled(isEnabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String?) {}
    override fun connectSSHAgent(): Int = -1
}
