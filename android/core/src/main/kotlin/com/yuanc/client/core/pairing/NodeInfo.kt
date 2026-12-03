package com.yuanc.client.core.pairing

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class NodeInfo(
    val host: String, @SerialName("reality_port") val realityPort: Int, @SerialName("hy2_port") val hy2Port: Int, val sni: String,
    @SerialName("reality_public_key") val realityPublicKey: String, @SerialName("short_id") val shortId: String, val uuid: String, @SerialName("hy2_password") val hy2Password: String,
    @SerialName("hy2_server_name") val hy2ServerName: String = "exitnode", @SerialName("hy2_certificate") val hy2Certificate: List<String> = emptyList(),
    @SerialName("hy2_obfs_password") val hy2ObfsPassword: String = "", @SerialName("time_zone") val timeZone: String = "", val country: String = ""
)
