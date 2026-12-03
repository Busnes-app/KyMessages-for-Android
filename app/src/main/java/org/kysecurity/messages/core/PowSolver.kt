package org.kysecurity.messages.core

import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

data class PowChallenge(
    val algorithm: String,
    val salt: String,
    val challenge: String,
    val maxNumber: Int,
    val expiresAt: Long,
    val signature: String,
)

/**
 * Solves KyMessages-Native's SHA-256 Proof-of-Work challenge (`GET /api/auth/pow-challenge`).
 * Caps [MAX_ALLOWED_NUMBER] so a malicious server cannot pin the device CPU indefinitely.
 */
object PowSolver {
    const val MAX_ALLOWED_NUMBER = 2_000_000
    private val HEX_64 = Regex("""^[0-9a-f]{64}$""")

    fun solve(challenge: PowChallenge): String {
        require(challenge.algorithm == "SHA-256") { "Unsupported PoW algorithm: ${challenge.algorithm}" }
        require(challenge.salt.isNotEmpty() && challenge.salt.length <= 128) { "Invalid PoW salt" }
        require(HEX_64.matches(challenge.challenge)) { "Invalid PoW challenge digest" }
        require(challenge.maxNumber in 1..MAX_ALLOWED_NUMBER) { "PoW difficulty out of bounds" }
        require(challenge.signature.isNotEmpty() && challenge.signature.length <= 256) { "Missing PoW signature" }

        val targetBytes = hexToBytes(challenge.challenge)
        val saltBytes = challenge.salt.toByteArray(StandardCharsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256")

        for (n in 1..challenge.maxNumber) {
            digest.reset()
            digest.update(saltBytes)
            digest.update(n.toString().toByteArray(StandardCharsets.US_ASCII))
            if (MessageDigest.isEqual(digest.digest(), targetBytes)) {
                val payload = JSONObject()
                    .put("algorithm", challenge.algorithm)
                    .put("salt", challenge.salt)
                    .put("challenge", challenge.challenge)
                    .put("number", n)
                    .put("maxnumber", challenge.maxNumber)
                    .put("expires_at", challenge.expiresAt)
                    .put("signature", challenge.signature)
                    .toString()
                return Base64.getEncoder().encodeToString(payload.toByteArray(StandardCharsets.UTF_8))
            }
        }
        throw IllegalStateException("Could not solve security challenge")
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[2 * i], 16)
            val lo = Character.digit(hex[2 * i + 1], 16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
