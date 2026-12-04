package com.yuanc.client.core.pairing

import kotlinx.serialization.json.*
import com.yuanc.client.core.logging.RedactingLog
import com.yuanc.client.core.net.Ipv4

class PairingFile(val rawJson: String, val node: NodeInfo, val deviceName: String?, val exportedAt: String?, val warning: String?) {
    fun registerSecrets(log: RedactingLog) {
        log.registerSecret(node.uuid)
        log.registerSecret(node.hy2Password)
        if (node.hy2ObfsPassword.isNotEmpty()) log.registerSecret(node.hy2ObfsPassword)
    }
    companion object {
        const val LEGACY_V1_WARNING = "配对文件是旧版,备用线路可能不可用,建议在小主机上重新导出"
        const val LEGACY_V2_WARNING = "配对文件是旧版,没有备用线路混淆参数;节点已启用混淆时备用线路不可用,建议在小主机上重新导出"
        private const val malformed = "配对文件格式不正确或缺少必填字段，请重新导出。"
        private fun fail(message: String): Nothing = throw PairingFormatException(message)
        private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
        private fun matches(value: String?, pattern: String) = value != null && Regex(pattern).matches(value)
        fun parse(json: String): PairingFile {
            val root = try { Json.parseToJsonElement(json) } catch (_: Exception) { fail(malformed) }
            val obj = root as? JsonObject ?: fail("配对文件版本不正确，请重新导出。")
            val version = str(obj["format"])
            if (version !in listOf("ycpair/1", "ycpair/2", "ycpair/3")) fail("配对文件版本不正确，请重新导出。")
            val n = obj["node"] as? JsonObject ?: fail("配对文件缺少出口信息。")
            if (version == "ycpair/3" || n.containsKey("hy2_obfs_password")) {
                if (!matches(str(n["hy2_obfs_password"]), "[A-Za-z0-9_-]{16,128}")) fail("备用线路混淆密码格式不正确，请重新导出。")
            }
            if (n.containsKey("time_zone") && !matches(str(n["time_zone"]), "[A-Za-z0-9 ._+/()-]{1,64}")) fail("配对文件的时区标识格式不正确,请重新导出。")
            if (n.containsKey("country") && !matches(str(n["country"]), "[A-Z]{2}")) fail("配对文件的国家码格式不正确,请重新导出。")
            fun string(key: String, default: String? = null, required: Boolean = true): String? {
                val e=n[key] ?: if (required) fail(malformed) else return default
                if (e is JsonNull) return null
                return str(e) ?: fail(malformed)
            }
            fun integer(key:String): Int {
                val e=n[key] as? JsonPrimitive ?: fail(malformed)
                if (e.isString || !Regex("-?(0|[1-9][0-9]*)").matches(e.content)) fail(malformed)
                return e.content.toIntOrNull() ?: fail(malformed)
            }
            val host=string("host"); val realityPort=integer("reality_port"); val hy2Port=integer("hy2_port"); val sni=string("sni")
            val publicKey=string("reality_public_key"); val shortId=string("short_id"); val uuid=string("uuid"); val password=string("hy2_password")
            val serverName=string("hy2_server_name","exitnode",false)
            val certElement=n["hy2_certificate"]
            val cert: List<String?>? = when(certElement) {
                null -> emptyList()
                is JsonNull -> null
                is JsonArray -> certElement.map { if (it is JsonNull) null else str(it) ?: fail(malformed) }
                else -> fail(malformed)
            }
            val obfs=string("hy2_obfs_password","",false); val zone=string("time_zone","",false); val country=string("country","",false)
            if (version != "ycpair/1" || n.containsKey("hy2_server_name") || n.containsKey("hy2_certificate")) {
                if (!n.containsKey("hy2_server_name") || serverName == null || serverName.length > 253 || !matches(serverName,"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")) fail("备用线路证书名称必须是合法主机名。")
                if (!n.containsKey("hy2_certificate") || cert == null || cert.size < 3 || cert.any { it.isNullOrBlank() || '\n' in it || '\r' in it } || cert.first() != "-----BEGIN CERTIFICATE-----" || cert.last() != "-----END CERTIFICATE-----") fail("备用线路证书必须为非空的逐行文本，并含正确的证书起止标记。")
            }
            if (host == null || !Ipv4.isCanonical(host)) fail("出口地址必须是四段数字地址。")
            if (realityPort !in 1..65535 || hy2Port !in 1..65535) fail("出口端口必须在 1 到 65535 之间。")
            if (!matches(publicKey,"[A-Za-z0-9_-]{43}")) fail("配对公钥格式不正确。")
            if (!matches(shortId,"[0-9A-Fa-f]{2,16}")) fail("配对短标识格式不正确。")
            if (!matches(uuid,"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")) fail("设备标识必须是第四版设备唯一标识。")
            if (password.isNullOrEmpty()) fail("配对密码不能为空。")
            if (sni.isNullOrBlank()) fail("配对文件缺少连接校验名称。")
            val node=NodeInfo(host!!,realityPort,hy2Port,sni,publicKey!!,shortId!!,uuid!!,password,serverName ?: "exitnode",cert?.filterNotNull() ?: emptyList(),obfs ?: "",zone ?: "",country ?: "")
            val deviceName = str(obj["device_name"])?.takeUnless { it.isBlank() }
            val exportedAt = str(obj["exported_at"])?.takeUnless { it.isBlank() }
            val warning = when (version) {
                "ycpair/3" -> null
                "ycpair/2" -> LEGACY_V2_WARNING
                else -> LEGACY_V1_WARNING
            }
            return PairingFile(json, node, deviceName, exportedAt, warning)
        }
    }
}
