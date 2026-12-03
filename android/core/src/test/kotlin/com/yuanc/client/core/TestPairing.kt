package com.yuanc.client.core

import com.yuanc.client.core.pairing.PairingFile

fun testPairing(name: String = "手机"): PairingFile = PairingFile.parse("""
    {"format":"ycpair/3","device_name":"$name","extra":"保留",
    "node":{"host":"1.2.3.4","reality_port":443,"hy2_port":443,"sni":"example.test",
    "reality_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"ab",
    "uuid":"00000000-0000-4000-8000-000000000001","hy2_password":"test-secret",
    "hy2_server_name":"exitnode","hy2_certificate":["-----BEGIN CERTIFICATE-----","TEST","-----END CERTIFICATE-----"],
    "hy2_obfs_password":"test-obfs-secret-123"}}
""".trimIndent())
