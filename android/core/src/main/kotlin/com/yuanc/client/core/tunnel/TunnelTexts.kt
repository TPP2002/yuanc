package com.yuanc.client.core.tunnel

import com.yuanc.client.core.state.ConnectionState
import com.yuanc.client.core.state.MessageKey
import com.yuanc.client.core.exit.ExitStatus

object TunnelTexts {
    const val CONNECTED_UNPROTECTED = "已连接 · 断网保护没打开"
    const val MANUAL_GUARDING = "需人工处理 · 多次重连都没连上"
    const val RECOVERING = "连接意外中断了。"
    const val ABANDONED = "连续 4 次都没能启动连接，请再点一次「连接」。"
    const val RETRIES_EXHAUSTED = "多次重连都没连上，手机现在上不了网。"
    const val RECOVERY_GAVE_UP = "连接反复意外中断，已停止自动重连。"
    const val ALERT_CHANNEL = "连接中断提醒"
    const val ALERT_INTERRUPTED = "连接意外中断了，点这里重新连接。"
    const val ALERT_REVOKED = "VPN 被系统或别的应用关掉了，点这里重新连接。"
    const val ALERT_GAVE_UP = "连接反复意外中断，已停止自动重连。点这里重新连接。"
    const val LOGIN_EXPIRED = "登录已到期，请重新登录。"
    const val CREDENTIALS_UNUSABLE = "登录凭据不可用，请重新登录。"
    const val ACCOUNT_DISABLED = "账号已停用，请联系管理员。"
    const val DEVICE_LIMIT = "设备数量已达到上限，请联系管理员。"
    const val DEVICE_REVOKED = "本设备已被吊销，请联系管理员。"
    const val INVALID_PARAMETERS = "请求参数不正确，请联系管理员。"
    const val SERVER_ERROR = "服务器返回异常，请联系管理员。"
    fun messageText(key: MessageKey): String? = when (key) {
        MessageKey.VerifyingLogin, MessageKey.ReverifyingLogin -> null
        MessageKey.OperationFailed -> START_FAILED
        MessageKey.LoginExpired -> LOGIN_EXPIRED
        MessageKey.CredentialsUnusable -> CREDENTIALS_UNUSABLE
        MessageKey.RetriesExhausted -> RETRIES_EXHAUSTED
        MessageKey.AccountDisabled -> ACCOUNT_DISABLED
        MessageKey.DeviceLimit -> DEVICE_LIMIT
        MessageKey.DeviceRevoked -> DEVICE_REVOKED
        MessageKey.InvalidParameters -> INVALID_PARAMETERS
        MessageKey.ServerError -> SERVER_ERROR
    }
    const val NO_PAIRING = "还没有导入配对文件，先导入再连接。"
    const val VPN_DENIED = "没拿到系统的 VPN 许可。再点「连接」并在系统弹窗里允许。"
    const val VPN_TAKEN = "别的 VPN 应用占用了 VPN。再点「连接」并在系统弹窗里允许。"
    const val START_FAILED = "连接没能启动，请再点一次「连接」。"
    const val REVOKED = "VPN 被系统或别的应用关掉了。"
    const val INTERRUPTED = "连接意外中断了，请重新连接。"
    const val SESSION_NAME = "澳洲出口"
    const val NOTIFICATION_CHANNEL = "连接状态"
    const val NOTIFICATION_TITLE = "澳洲出口"
    const val NOTIFICATION_DISCONNECT = "断开"
    const val CONNECTED_VERIFIED = "已连接 · 出口与澳洲节点一致"
    const val CONNECTED_MISMATCH = "已连接 · 出口与澳洲节点不一致"
    const val CONNECTED_UNVERIFIABLE = "已连接 · 出口无法核验"
    const val CONNECTED_CHECKING = "已连接 · 正在核验出口"
    const val CONNECTING = "正在连接"
    const val RECONNECTING = "正在重连"
    fun notificationText(snapshot: TunnelSnapshot): String =
        when (snapshot.state) {
            ConnectionState.Connected -> when {
                snapshot.exit == ExitStatus.Mismatch -> CONNECTED_MISMATCH
                snapshot.protection?.isProtected == false -> CONNECTED_UNPROTECTED
                snapshot.exit == ExitStatus.Verified -> CONNECTED_VERIFIED
                snapshot.exit == ExitStatus.Unverifiable -> CONNECTED_UNVERIFIABLE
                else -> CONNECTED_CHECKING
            }
            ConnectionState.Connecting -> CONNECTING
            ConnectionState.Reconnecting -> RECONNECTING
            ConnectionState.NeedsManual -> if (snapshot.guarding) MANUAL_GUARDING else snapshot.state.label
            else -> snapshot.state.label
        }
}
