package com.yuanc.client.core.session

import com.yuanc.client.core.pairing.NodeInfo
import java.time.Instant

enum class AuthResult { Ok, InvalidToken, Disabled, Expired, DeviceLimit, Revoked, RateLimited, InviteNotFound, Network, InvalidParameters, UnexpectedResponse }
class AuthResponse<out T>(val result: AuthResult, val value: T? = null, val statusCode: Int? = null)
data class SessionResponse(val sessionToken: String, val sessionExpiresAt: Instant, val accountExpiresAt: Instant, val node: NodeInfo)
