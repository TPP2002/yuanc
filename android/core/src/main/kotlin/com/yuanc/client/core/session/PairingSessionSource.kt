package com.yuanc.client.core.session

import com.yuanc.client.core.logging.NullLogSink
import com.yuanc.client.core.logging.RedactingLog
import com.yuanc.client.core.pairing.PairingFile
import java.time.Instant
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

class PairingSessionSource(private val pairing: PairingFile, log: RedactingLog? = null) : SessionSource {
    init { pairing.registerSecrets(log ?: RedactingLog(NullLogSink)) }
    override val mode = "自用模式"
    override suspend fun getSession(): AuthResponse<SessionResponse> {
        currentCoroutineContext().ensureActive()
        return AuthResponse(AuthResult.Ok, SessionResponse("", Instant.MAX, Instant.MAX, pairing.node))
    }
}
