package com.yuanc.client.tunnel

import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import com.yuanc.client.core.logging.RedactingLog
import com.yuanc.client.core.tunnel.TunAddressPlan
import com.yuanc.client.core.tunnel.TunSlot
import com.yuanc.client.core.tunnel.TunnelTexts
import io.nekohasekai.libbox.*
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.InterfaceAddress
import java.net.NetworkInterface
import io.nekohasekai.libbox.NetworkInterface as BoxInterface

class LibboxPlatform(
    private val service: VpnService,
    private val connectivity: ConnectivityManager,
    private val monitor: DefaultNetworkMonitor,
    private val tunSlot: TunSlot<ParcelFileDescriptor>,
    private val log: RedactingLog,
) : PlatformInterface {
    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun usePlatformAutoDetectInterfaceControl() = true
    override fun autoDetectInterfaceControl(fd: Int) {
        check(service.protect(fd)) { "protect failed" }
    }

    private fun prefixes(iterator: RoutePrefixIterator): List<Pair<String, Int>> {
        val result = mutableListOf<Pair<String, Int>>()
        while (iterator.hasNext()) {
            val item = iterator.next()
            result.add(item.address() to item.prefix())
        }
        return result
    }

    private fun strings(iterator: StringIterator): List<String> {
        val result = mutableListOf<String>()
        while (iterator.hasNext()) result.add(iterator.next())
        return result
    }

    override fun openTun(options: TunOptions): Int {
        check(VpnService.prepare(service) == null)
        val include = strings(options.includePackage)
        val exclude = strings(options.excludePackage)
        check(include.isEmpty() && exclude.isEmpty())
        val a4 = prefixes(options.inet4Address)
        val a6 = prefixes(options.inet6Address)
        val r4 = prefixes(options.inet4RouteAddress)
        val r6 = prefixes(options.inet6RouteAddress)
        val e4 = prefixes(options.inet4RouteExcludeAddress)
        val e6 = prefixes(options.inet6RouteExcludeAddress)
        val range4 = prefixes(options.inet4RouteRange)
        val range6 = prefixes(options.inet6RouteRange)
        val dns = strings(options.dnsServerAddress)
        val auto = options.autoRoute
        val dnsMode = options.dnsMode.value
        val builder = service.Builder().setSession(TunnelTexts.SESSION_NAME).setMtu(options.mtu).setMetered(false)
        // IPv4 地址按 /32 交给系统,原前缀另加路由:掩码不是 /32 时系统会先删后加这个地址,
        // 删的那一下会清掉绑在它上面的端口,连接库刚开的 TCP 接收端口被清后界面显示已连接但所有连接被拒。
        val plan = TunAddressPlan.plan(a4, a6)
        plan.addresses.forEach { builder.addAddress(it.first, it.second) }
        if (auto) {
            if (dnsMode != Libbox.DNSModeDisabled) dns.forEach { builder.addDnsServer(it) }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                (if (r4.isEmpty() && a4.isNotEmpty()) listOf("0.0.0.0" to 0) else r4).forEach { builder.addRoute(IpPrefix(InetAddress.getByName(it.first), it.second)) }
                (if (r6.isEmpty() && a6.isNotEmpty()) listOf("::" to 0) else r6).forEach { builder.addRoute(IpPrefix(InetAddress.getByName(it.first), it.second)) }
                plan.routes.forEach { builder.addRoute(IpPrefix(InetAddress.getByName(it.first), it.second)) }
                (e4 + e6).forEach { builder.excludeRoute(IpPrefix(InetAddress.getByName(it.first), it.second)) }
            } else {
                (range4 + range6).forEach { builder.addRoute(it.first, it.second) }
                plan.routes.forEach { builder.addRoute(it.first, it.second) }
            }
        }
        val fingerprint = listOf(options.mtu, a4, a6, r4, r6, e4, e6, range4, range6, dns, auto, dnsMode).toString()
        val reuse = tunSlot.reuseCount
        val descriptor = tunSlot.acquire(fingerprint) { builder.establish() ?: error("establish returned null") }
        log.write(if (tunSlot.reuseCount != reuse) "网卡沿用" else "网卡已建好")
        return descriptor.fd
    }

    override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): ConnectionOwner {
        val uid = connectivity.getConnectionOwnerUid(ipProtocol, InetSocketAddress(sourceAddress, sourcePort), InetSocketAddress(destinationAddress, destinationPort))
        check(uid != Process.INVALID_UID)
        val packages = service.packageManager.getPackagesForUid(uid)?.toList().orEmpty()
        return ConnectionOwner().apply {
            userId = uid
            userName = packages.firstOrNull() ?: ""
            setAndroidPackageNames(StringArray(packages.iterator()))
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = monitor.setListener(listener)
    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = monitor.setListener(null)

    override fun getInterfaces(): NetworkInterfaceIterator {
        val system = NetworkInterface.getNetworkInterfaces().toList()
        val interfaces = mutableListOf<BoxInterface>()
        for (network in connectivity.allNetworks) {
            val properties = connectivity.getLinkProperties(network) ?: continue
            val caps = connectivity.getNetworkCapabilities(network) ?: continue
            val nic = system.find { it.name == properties.interfaceName } ?: continue
            val item = BoxInterface()
            item.name = properties.interfaceName
            item.index = nic.index
            item.dnsServer = StringArray(properties.dnsServers.mapNotNull { it.hostAddress }.iterator())
            item.gateway = StringArray(properties.routes.filter { it.destination.prefixLength == 0 }.mapNotNull { it.gateway }.filterNot { it.isAnyLocalAddress }.mapNotNull { it.hostAddress }.iterator())
            item.type = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }
            runCatching { item.mtu = nic.mtu }
            item.addresses = StringArray(nic.interfaceAddresses.map { it.toPrefix() }.iterator())
            var flags = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) OsConstants.IFF_UP or OsConstants.IFF_RUNNING else 0
            if (nic.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
            if (nic.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
            if (nic.supportsMulticast()) flags = flags or OsConstants.IFF_MULTICAST
            item.flags = flags
            item.metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            interfaces.add(item)
        }
        return InterfaceArray(interfaces.iterator())
    }

    private fun InterfaceAddress.toPrefix(): String {
        val host = if (address is Inet6Address) Inet6Address.getByAddress(address.address).hostAddress else address.hostAddress
        return "$host/$networkPrefixLength"
    }

    private class StringArray(private val iterator: Iterator<String>) : StringIterator {
        override fun len() = 0
        override fun hasNext() = iterator.hasNext()
        override fun next() = iterator.next()
    }
    private class InterfaceArray(private val iterator: Iterator<BoxInterface>) : NetworkInterfaceIterator {
        override fun hasNext() = iterator.hasNext()
        override fun next() = iterator.next()
    }
    override fun underNetworkExtension() = false
    override fun includeAllNetworks() = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() {}
    override fun sendNotification(notification: Notification) {}
    override fun cancelNotification(identifier: String, typeID: Int) {}
    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun registerMyInterface(name: String?) {}
    override fun usePlatformShell() = false
    override fun checkPlatformShell(): Unit = error("not supported")
    override fun openShellSession(user: PlatformUser?, command: String?, environ: StringIterator?, term: String?, rows: Int, cols: Int): ShellSession = error("not supported")
    override fun lookupUser(username: String?): PlatformUser = error("not supported")
    override fun lookupSFTPServer(): String = error("not supported")
    override fun readSystemSSHHostKey(): String = error("not supported")
    override fun tailscaleHostname() = ""
    override fun usePlatformBridge() = false
    override fun createBridge(options: BridgeOptions?): BridgeSession = error("not supported")
}
