package org.kysecurity.messages.core

import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Base64

/** Leaf-certificate SHA-256 pins (`sha256/<standard-base64>`). */
object TlsPins {
    private const val PREFIX = "sha256/"
    private val PIN_PATTERN = Regex("""^sha256/[A-Za-z0-9+/]{43}=$""")

    fun valid(pin: String): Boolean = PIN_PATTERN.matches(pin)

    fun ofLeaf(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        return PREFIX + Base64.getEncoder().encodeToString(digest)
    }

    fun matches(cert: X509Certificate, expectedPin: String): Boolean {
        if (!valid(expectedPin)) return false
        val actual = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val expected = try {
            Base64.getDecoder().decode(expectedPin.removePrefix(PREFIX))
        } catch (_: IllegalArgumentException) {
            return false
        }
        return expected.size == 32 && MessageDigest.isEqual(actual, expected)
    }
}
