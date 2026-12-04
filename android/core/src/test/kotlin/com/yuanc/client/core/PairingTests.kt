package com.yuanc.client.core

// 跳过 PairingStoreKeepsWholeDocumentEncryptedAndClears、PairingTakesPriorityOverServerAndClearRestoresFallbackOrUnconfigured、AuthNodeDeserializationUsesSameBackupTlsAsPairing（电脑专属）；PairingConnectRefreshAndDisconnectNeverCallHttp、LocalSessionHasFixedLifetimeAndRegistersAllThreeSecrets、CannotReplacePairingWhileProtectionIsActiveAndClearUpdatesMode 移交 CONNECT / KILLSWITCH。
import com.yuanc.client.core.pairing.*
import com.yuanc.client.core.render.AndroidConfigRenderer
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import org.junit.jupiter.params.provider.Arguments
import java.io.File

class PairingTests {
    @Test fun optionalMetadataPreservesStrings() {
        val root = JsonObject(document() + mapOf("device_name" to JsonPrimitive(" 手机 "), "exported_at" to JsonPrimitive(" 2026-12-04 ")))
        val pair = parsed(root)
        assertEquals(" 手机 ", pair.deviceName)
        assertEquals(" 2026-12-04 ", pair.exportedAt)
    }
    @Test fun missingBlankAndNonStringMetadataAreNull() {
        val original = document().filterKeys { it != "device_name" && it != "exported_at" }
        val variants = listOf(emptyMap(), mapOf("device_name" to JsonPrimitive("  "), "exported_at" to JsonPrimitive(" ")), mapOf("device_name" to JsonPrimitive(42), "exported_at" to JsonPrimitive(false)))
        variants.forEach { values ->
            val pair = parsed(JsonObject(original + values))
            assertNull(pair.deviceName)
            assertNull(pair.exportedAt)
        }
    }
    companion object {
        private val json = Json
        private val dir = File(System.getProperty("yc.repoRoot"), "node/tests/golden/proxy")
        private fun input() = json.parseToJsonElement(File(dir, "inputs.json").readText()).jsonObject
        private fun document(): JsonObject {
            val i = input(); val c = i["context"]!!.jsonObject; val d = i["device"]!!.jsonObject; val r = c["reality"]!!.jsonObject
            return buildJsonObject {
                put("format", "ycpair/3"); put("exported_at", "2026-10-22T00:00:00+00:00")
                put("node", buildJsonObject {
                    put("host", c["server_host"]!!); put("reality_port", 443); put("hy2_port", 24443); put("sni", "www.microsoft.com")
                    put("reality_public_key", r["public_key"]!!); put("short_id", r["short_id"]!!); put("uuid", d["uuid"]!!); put("hy2_password", d["hy2_password"]!!)
                    put("hy2_server_name", c["hy2_server_name"]!!); put("hy2_certificate", c["hy2_certificate"]!!); put("hy2_obfs_password", c["hy2_obfs_password"]!!)
                })
            }
        }
        private fun edit(field: String, value: JsonElement?, root: JsonObject = document()): JsonObject = buildJsonObject {
            root.forEach { (k,v) -> if (k != "node" && k != field) put(k,v) }
            if (field == "format") { if (value != null) put(field,value); put("node",root["node"]!!) }
            else put("node", buildJsonObject { root["node"]!!.jsonObject.forEach { (k,v) -> if (k != field) put(k,v) }; if (value != null) put(field,value) })
        }
        private fun parsed(root: JsonObject = document()) = PairingFile.parse(root.toString())
        private const val formatError = "配对文件格式不正确或缺少必填字段，请重新导出。"
        private const val nameError = "备用线路证书名称必须是合法主机名。"
        private const val certError = "备用线路证书必须为非空的逐行文本，并含正确的证书起止标记。"
        private const val obfsError = "备用线路混淆密码格式不正确，请重新导出。"
        @JvmStatic fun invalidFields(): List<Arguments> {
            val cases = mutableListOf<Arguments>()
            fun add(key:String, value:String, message:String) { cases.add(Arguments.of(key,value,message)) }
            val tz="配对文件的时区标识格式不正确,请重新导出。"; val country="配对文件的国家码格式不正确,请重新导出。"
            listOf("\"bad;zone\"","42","null","\"\"").forEach { add("time_zone",it,tz) }
            listOf("\"au\"","42","null","\"\"").forEach { add("country",it,country) }
            add("format","\"ycpair/4\"","配对文件版本不正确，请重新导出。")
            listOf("\"node.invalid\"","\"::1\"","\"127.1\"","\"2130706433\"","\"203.0.113.999\"","null").forEach { add("host",it,"出口地址必须是四段数字地址。") }
            listOf("reality_port","hy2_port").forEach { k -> listOf("0","65536").forEach { add(k,it,"出口端口必须在 1 到 65535 之间。") } }
            add("hy2_port","\"24443\"",formatError)
            listOf("\"short\"","\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+\"").forEach { add("reality_public_key",it,"配对公钥格式不正确。") }
            listOf("\"x1\"","\"1\"","\"0123456789abcdef0\"").forEach { add("short_id",it,"配对短标识格式不正确。") }
            listOf("\"00000000-0000-1000-8000-000000000001\"","\"00000000-0000-4000-0000-000000000001\"","null").forEach { add("uuid",it,"设备标识必须是第四版设备唯一标识。") }
            listOf("\"\"","null").forEach { add("hy2_password",it,"配对密码不能为空。") }; add("sni","null","配对文件缺少连接校验名称。")
            listOf("null","123","\"\"","\"bad name\"","\"bad_name\"","\"-bad.test\"","\"bad-.test\"","\"bad..test\"","\"*.test\"").forEach { add("hy2_server_name",it,if(it=="123") formatError else nameError) }
            listOf("null","\"not-an-array\"","[]","[123]","[\"-----BEGIN CERTIFICATE-----\",null,\"-----END CERTIFICATE-----\"]","[\"-----BEGIN CERTIFICATE-----\",\"\",\"-----END CERTIFICATE-----\"]","[\"-----BEGIN CERTIFICATE-----\",\"   \",\"-----END CERTIFICATE-----\"]","[\"wrong header\",\"TEST\",\"-----END CERTIFICATE-----\"]","[\"-----BEGIN CERTIFICATE-----\",\"TEST\",\"wrong footer\"]","[\"-----BEGIN CERTIFICATE-----\",\"TEST\\nLINE\",\"-----END CERTIFICATE-----\"]").forEach { add("hy2_certificate",it,if(it=="\"not-an-array\"" || it=="[123]") formatError else certError) }
            listOf("null","123","\"\"","\"abcdefghijklmno\"","\"contains space 0123456789\"","\"with=equals-0123456789\"").forEach { add("hy2_obfs_password",it,obfsError) }
            listOf("null","1.5","2147483648").forEach { add("reality_port",it,formatError) }
            add("sni","123",formatError)
            add("host","\"203.00.113.10\"","出口地址必须是四段数字地址。")
            return cases
        }
    }
    @ParameterizedTest @MethodSource("invalidFields") fun invalid(field:String,value:String,message:String) {
        val e=assertThrows(PairingFormatException::class.java) { parsed(edit(field,json.parseToJsonElement(value))) }
        assertEquals(message,e.message); val n=parsed().node
        listOf(n.uuid,n.hy2Password,n.hy2ObfsPassword).forEach { assertFalse(e.message!!.contains(it)) }
    }
    @ParameterizedTest @ValueSource(strings=["ycpair/2","ycpair/3"]) fun environment(version:String) {
        var d=edit("format",JsonPrimitive(version)); assertEquals("",parsed(d).node.timeZone); assertEquals("",parsed(d).node.country)
        d=edit("time_zone",JsonPrimitive("Australia/Perth"),d); d=edit("country",JsonPrimitive("AU"),d)
        assertEquals("Australia/Perth",parsed(d).node.timeZone); assertEquals("AU",parsed(d).node.country)
    }
    @ParameterizedTest @ValueSource(strings=["{","null","[]","{}","{\"format\":\"ycpair/1\",\"node\":null}","{\"format\":\"ycpair/1\",\"node\":{}} "]) fun malformed(s:String) {
        val expected=when(s) { "{" -> formatError; "{\"format\":\"ycpair/1\",\"node\":null}" -> "配对文件缺少出口信息。"; "{\"format\":\"ycpair/1\",\"node\":{}} " -> formatError; else -> "配对文件版本不正确，请重新导出。" }
        assertEquals(expected,assertThrows(PairingFormatException::class.java){ PairingFile.parse(s) }.message)
    }
    @ParameterizedTest @ValueSource(ints=[1,65535]) fun boundaries(port:Int) {
        var d=edit("reality_port",JsonPrimitive(port)); d=edit("hy2_port",JsonPrimitive(port),d); d=edit("short_id",JsonPrimitive(if(port==1) "ab" else "0123456789ABCDEF"),d)
        val o=AndroidConfigRenderer.render(parsed(d).node)["outbounds"]!!.jsonArray
        assertEquals(port,o[0].jsonObject["server_port"]!!.jsonPrimitive.int); assertEquals(port,o[1].jsonObject["server_port"]!!.jsonPrimitive.int)
    }
    @ParameterizedTest @ValueSource(strings=["hy2_server_name","hy2_certificate"]) fun missingBackup(key:String) { assertEquals(if(key=="hy2_server_name") nameError else certError,assertThrows(PairingFormatException::class.java){ parsed(edit(key,null)) }.message) }
    @ParameterizedTest @ValueSource(strings=["exitnode","backup.example.test","backup-1.example.test"]) fun backupName(name:String) {
        val p=parsed(edit("hy2_server_name",JsonPrimitive(name))); assertNull(p.warning); val o=AndroidConfigRenderer.render(p.node)["outbounds"]!!.jsonArray
        assertEquals(p.node.sni,o[0].jsonObject["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content); val tls=o[1].jsonObject["tls"]!!.jsonObject
        assertEquals(name,tls["server_name"]!!.jsonPrimitive.content); assertEquals(p.node.hy2Certificate,tls["certificate"]!!.jsonArray.map{it.jsonPrimitive.content})
    }
    @ParameterizedTest @ValueSource(strings=["ycpair/1","ycpair/2"]) fun oldObfs(version:String) { val d=edit("hy2_obfs_password",JsonPrimitive("bad obfs value"),edit("format",JsonPrimitive(version))); assertEquals(obfsError,assertThrows(PairingFormatException::class.java){parsed(d)}.message) }
    @Test fun longNames() { listOf("a".repeat(64),List(4){"a".repeat(63)}.joinToString(".")).forEach { assertEquals(nameError,assertThrows(PairingFormatException::class.java){parsed(edit("hy2_server_name",JsonPrimitive(it)))}.message) } }
    @Test fun missingObfs() { assertEquals(obfsError,assertThrows(PairingFormatException::class.java){parsed(edit("hy2_obfs_password",null))}.message) }
    @Test fun urltest() { val o=AndroidConfigRenderer.render(parsed().node)["outbounds"]!!.jsonArray.last().jsonObject; assertEquals(300,o["tolerance"]!!.jsonPrimitive.int); assertEquals(listOf("type","tag","outbounds","url","interval","tolerance"),o.keys.toList()) }
    @Test fun obfs() { val p=parsed(); assertNull(p.warning); val o=AndroidConfigRenderer.render(p.node)["outbounds"]!!.jsonArray[1].jsonObject; assertEquals(listOf("type","tag","server","server_port","password","obfs","tls"),o.keys.toList()); assertEquals("salamander",o["obfs"]!!.jsonObject["type"]!!.jsonPrimitive.content); assertEquals(p.node.hy2ObfsPassword,o["obfs"]!!.jsonObject["password"]!!.jsonPrimitive.content) }
    @Test fun oldVersion1() {
        var v1=edit("format",JsonPrimitive("ycpair/1")); v1=edit("hy2_server_name",null,v1); v1=edit("hy2_certificate",null,v1)
        val p1=parsed(v1); assertEquals("配对文件是旧版,备用线路可能不可用,建议在小主机上重新导出",p1.warning); val result=AndroidConfigRenderer.render(p1.node); val b1=result["outbounds"]!!.jsonArray[1].jsonObject; assertEquals("exitnode",b1["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content); assertFalse(b1["tls"]!!.jsonObject.containsKey("certificate")); assertEquals(oldGolden(removeCertificate=true),result)
    }
    @Test fun oldVersion2() { var v2=edit("format",JsonPrimitive("ycpair/2")); v2=edit("hy2_obfs_password",null,v2); val p2=parsed(v2); assertEquals("配对文件是旧版,没有备用线路混淆参数;节点已启用混淆时备用线路不可用,建议在小主机上重新导出",p2.warning); assertEquals("",p2.node.hy2ObfsPassword); val result=AndroidConfigRenderer.render(p2.node); assertFalse(result["outbounds"]!!.jsonArray[1].jsonObject.containsKey("obfs")); assertEquals(oldGolden(removeCertificate=false),result) }
    private fun oldGolden(removeCertificate:Boolean):JsonObject {
        val expected=json.parseToJsonElement(File(dir,"client-android.json").readText()).jsonObject
        val out=expected["outbounds"]!!.jsonArray.toMutableList(); val backup=out[1].jsonObject.toMutableMap()
        if(removeCertificate) backup["tls"]=JsonObject(backup["tls"]!!.jsonObject.filterKeys { it != "certificate" }) else backup.remove("obfs")
        out[1]=JsonObject(backup)
        return JsonObject(expected.filterKeys { it != "_comment" }.toMutableMap().apply { put("outbounds",JsonArray(out)) })
    }
    @Test fun golden() {
        val result=AndroidConfigRenderer.render(parsed().node); val expected=json.parseToJsonElement(File(dir,"client-android.json").readText()).jsonObject
        assertEquals(JsonObject(expected.filterKeys{it!="_comment"}),result); assertFalse(result.toString().contains(input()["context"]!!.jsonObject["reality"]!!.jsonObject["private_key"]!!.jsonPrimitive.content))
        assertEquals(listOf("vless","hysteria2","urltest"),result["outbounds"]!!.jsonArray.map{it.jsonObject["type"]!!.jsonPrimitive.content})
    }
}
