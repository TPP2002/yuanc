package com.yuanc.client.core.render

import com.yuanc.client.core.pairing.NodeInfo
import kotlinx.serialization.json.*

object AndroidConfigRenderer {
    fun renderText(node: NodeInfo): String = render(node).toString()

    // 虚拟网卡只配 IPv4 地址:没有 IPv6 地址和路由时系统自己拦掉 IPv6;配了 IPv6 地址,连接库开 IPv6 接收端口要等 1 秒重试,这 1 秒全机不通。
    fun render(node: NodeInfo): JsonObject = buildJsonObject {
        put("log", buildJsonObject { put("disabled",true) })
        put("dns", buildJsonObject {
            put("servers",buildJsonArray { add(buildJsonObject { put("type","https"); put("tag","dns-remote"); put("server","1.1.1.1"); put("detour","proxy") }) })
            put("final","dns-remote"); put("strategy","ipv4_only")
        })
        put("inbounds",buildJsonArray { add(buildJsonObject {
            put("type","tun"); put("tag","tun-in"); put("address",buildJsonArray { add("172.19.0.1/30") })
            put("auto_route",true); put("strict_route",true); put("stack","system"); put("platform",buildJsonObject { put("http_proxy",buildJsonObject { put("enabled",false) }) })
        }) })
        put("outbounds",buildJsonArray {
            add(buildJsonObject {
                put("type","vless"); put("tag","main"); put("server",node.host); put("server_port",node.realityPort); put("uuid",node.uuid); put("flow","xtls-rprx-vision")
                put("tls",buildJsonObject { put("enabled",true); put("server_name",node.sni); put("utls",buildJsonObject { put("enabled",true); put("fingerprint","chrome") }); put("reality",buildJsonObject { put("enabled",true); put("public_key",node.realityPublicKey); put("short_id",node.shortId) }) })
            })
            add(buildJsonObject {
                put("type","hysteria2"); put("tag","backup"); put("server",node.host); put("server_port",node.hy2Port); put("password",node.hy2Password)
                if (node.hy2ObfsPassword.isNotEmpty()) put("obfs",buildJsonObject { put("type","salamander"); put("password",node.hy2ObfsPassword) })
                put("tls",buildJsonObject { put("enabled",true); put("server_name",node.hy2ServerName); if (node.hy2Certificate.isNotEmpty()) put("certificate",buildJsonArray { node.hy2Certificate.forEach { add(it) } }) })
            })
            add(buildJsonObject { put("type","urltest"); put("tag","proxy"); put("outbounds",buildJsonArray { add("main"); add("backup") }); put("url","https://www.gstatic.com/generate_204"); put("interval","1m"); put("tolerance",300) })
        })
        put("route",buildJsonObject { put("final","proxy"); put("rules",buildJsonArray { add(buildJsonObject { put("action","sniff") }); add(buildJsonObject { put("ip_version",6); put("action","reject") }); add(buildJsonObject { put("protocol","dns"); put("action","hijack-dns") }) }); put("auto_detect_interface",true) })
    }
}
