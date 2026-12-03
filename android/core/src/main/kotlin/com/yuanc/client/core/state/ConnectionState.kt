package com.yuanc.client.core.state

enum class ConnectionState(val label: String) { Disconnected("未连接"), Connecting("连接中"), Connected("已连接"), Reconnecting("重连中"), NeedsLogin("需重新登录"), NeedsManual("需人工处理") }
