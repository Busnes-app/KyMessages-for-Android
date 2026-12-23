package org.kysecurity.messages.core

import java.util.concurrent.ThreadLocalRandom

/**
 * Waits after a lost connection, doubling up to [capMs]. Half of each wait is random, so phones
 * that lost the server at the same moment don't all come back at the same moment.
 */
class RetryDelay(
    private val firstMs: Long,
    private val capMs: Long,
    private val random: () -> Double = { ThreadLocalRandom.current().nextDouble() },
) {
    fun forAttempt(attempt: Int): Long {
        val half = minOf(firstMs shl attempt.coerceIn(0, 20), capMs) / 2
        return half + (half * random()).toLong()
    }
}
