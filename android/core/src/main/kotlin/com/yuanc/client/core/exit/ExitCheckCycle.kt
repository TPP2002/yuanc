package com.yuanc.client.core.exit

class ExitCheckCycle(private val nodeHost: String, private val unverifiableHint: String) {
    companion object {
        const val FIRST_DELAY_MS = 3000L
        const val RETRY_DELAY_MS = 5000L
        const val ATTEMPTS = 5
        const val RECHECK_MS = 300000L
        const val UNVERIFIABLE_RECHECK_MS = 60000L
    }
    var status = ExitStatus.Unchecked
        private set
    var hint: String? = null
        private set
    var address: String? = null
        private set
    var attempt = 0
        private set
    var unverifiableRounds = 0
        private set
    fun start(): Long {
        address = null
        status = ExitStatus.Checking
        attempt = 1
        unverifiableRounds = 0
        hint = null
        return FIRST_DELAY_MS
    }
    fun probeStarting() {
        check(attempt != 0)
        status = ExitStatus.Checking
    }
    fun onResult(result: ExitProbeResult?): Long {
        check(attempt != 0)
        if (result != null) {
            address = result.address
            unverifiableRounds = 0
            attempt = 1
            status = if (result.address == nodeHost) ExitStatus.Verified else ExitStatus.Mismatch
            hint = if (status == ExitStatus.Verified) null else ExitTexts.MISMATCH
            return RECHECK_MS
        }
        if (attempt < ATTEMPTS) {
            attempt++
            return RETRY_DELAY_MS
        }
        address = null
        status = ExitStatus.Unverifiable
        unverifiableRounds++
        hint = unverifiableHint
        attempt = 1
        return UNVERIFIABLE_RECHECK_MS
    }
    fun stop() {
        address = null
        status = ExitStatus.Unchecked
        hint = null
        attempt = 0
        unverifiableRounds = 0
    }
}
