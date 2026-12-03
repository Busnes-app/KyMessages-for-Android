package org.kysecurity.messages.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

class PowSolverTest {
    @Test
    fun solvesSha256ChallengeMatchingServerFormat() {
        val salt = "abcdef0123456789abcdef0123456789"
        val secretNumber = 417
        val target = MessageDigest.getInstance("SHA-256")
            .digest((salt + secretNumber).toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

        val token = PowSolver.solve(
            PowChallenge(
                algorithm = "SHA-256",
                salt = salt,
                challenge = target,
                maxNumber = 1000,
                expiresAt = 1800000000L,
                signature = "sig-hmac",
            ),
        )
        val decoded = JSONObject(String(Base64.getDecoder().decode(token), StandardCharsets.UTF_8))
        assertEquals("SHA-256", decoded.getString("algorithm"))
        assertEquals(salt, decoded.getString("salt"))
        assertEquals(target, decoded.getString("challenge"))
        assertEquals(secretNumber, decoded.getInt("number"))
        assertEquals(1000, decoded.getInt("maxnumber"))
        assertEquals(1800000000L, decoded.getLong("expires_at"))
        assertEquals("sig-hmac", decoded.getString("signature"))
    }

    @Test
    fun rejectsUnboundedDifficultyOrUnsupportedAlgorithm() {
        assertThrows(IllegalArgumentException::class.java) {
            PowSolver.solve(
                PowChallenge(
                    algorithm = "SHA-256",
                    salt = "abc",
                    challenge = "0".repeat(64),
                    maxNumber = PowSolver.MAX_ALLOWED_NUMBER + 1,
                    expiresAt = 1800000000L,
                    signature = "sig",
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PowSolver.solve(
                PowChallenge(
                    algorithm = "MD5",
                    salt = "abc",
                    challenge = "0".repeat(64),
                    maxNumber = 10,
                    expiresAt = 1800000000L,
                    signature = "sig",
                ),
            )
        }
    }
}
