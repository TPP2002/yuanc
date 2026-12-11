package com.yuanc.client.core.tunnel

/**
 * 交给系统的网卡地址和补充路由。
 * IPv4 一律按 /32 交:掩码不是 /32 时系统会先删后加这个地址,删的那一下会清掉绑在它上面的端口。
 * 原前缀另加一条路由,前缀里的其他地址仍然进网卡。IPv6 原样交。
 */
object TunAddressPlan {
    data class Plan(val addresses: List<Pair<String, Int>>, val routes: List<Pair<String, Int>>)

    fun plan(inet4: List<Pair<String, Int>>, inet6: List<Pair<String, Int>>): Plan {
        val routes = inet4.map { network(it.first, it.second) to it.second }.filter { it.second < 32 }.distinct()
        return Plan(inet4.map { it.first to 32 } + inet6, routes)
    }

    private fun network(address: String, length: Int): String {
        require(length in 0..32) { "IPv4 前缀长度不在 0~32:$length" }
        val parts = address.split(".")
        require(parts.size == 4) { "不是 IPv4 地址:$address" }
        var value = 0L
        for (part in parts) {
            val octet = part.toIntOrNull()
            require(octet != null && octet in 0..255 && part == octet.toString()) { "不是 IPv4 地址:$address" }
            value = (value shl 8) or octet.toLong()
        }
        val mask = if (length == 0) 0L else (0xFFFFFFFFL shl (32 - length)) and 0xFFFFFFFFL
        val base = value and mask
        return listOf(24, 16, 8, 0).joinToString(".") { ((base shr it) and 0xFF).toString() }
    }
}
