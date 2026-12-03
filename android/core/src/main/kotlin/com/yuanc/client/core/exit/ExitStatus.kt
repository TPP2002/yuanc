package com.yuanc.client.core.exit

enum class ExitStatus(val label: String) { Unchecked("未检测"), Checking("核验中"), Verified("与澳洲节点一致"), Mismatch("不一致"), Unverifiable("无法核验") }
