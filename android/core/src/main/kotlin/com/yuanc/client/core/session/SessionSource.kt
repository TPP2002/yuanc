package com.yuanc.client.core.session

interface SessionSource {
    val mode: String
    suspend fun getSession(): AuthResponse<SessionResponse>
}
