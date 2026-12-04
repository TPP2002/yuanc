package com.yuanc.client.tunnel

import com.yuanc.client.core.exit.ExitCheckCycle
import com.yuanc.client.core.exit.ExitProbeResult
import com.yuanc.client.core.exit.ExitStatus
import com.yuanc.client.core.exit.ExitTexts
import com.yuanc.client.core.logging.RedactingLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class ExitChecker(
    private val scope: CoroutineScope,
    private val nodeHost: String,
    private val probe: suspend () -> ExitProbeResult?,
    private val log: RedactingLog,
    private val onUpdate: (ExitStatus, String?, String?) -> Unit,
) {
    private var job: Job? = null
    private var cycle: ExitCheckCycle? = null

    fun start() {
        val next = ExitCheckCycle(nodeHost, ExitTexts.PAIRING_UNVERIFIABLE)
        cycle = next
        job = scope.launch {
            var wait = next.start()
            onUpdate(next.status, next.hint, next.address)
            while (true) {
                delay(wait)
                next.probeStarting()
                onUpdate(next.status, next.hint, next.address)
                val attempt = next.attempt
                val result = probe()
                wait = next.onResult(result)
                onUpdate(next.status, next.hint, next.address)
                val text = when {
                    result == null && next.status == ExitStatus.Unverifiable -> "出口核验：无法核验，已连续 ${next.unverifiableRounds} 轮"
                    result == null -> "出口核验：第 ${attempt} 次没有回应"
                    next.status == ExitStatus.Verified -> "出口核验：与澳洲节点一致"
                    else -> "出口核验：不一致"
                }
                log.write(text)
            }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
        cycle?.stop()
        cycle = null
    }
}
