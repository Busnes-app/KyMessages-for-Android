package org.kysecurity.messages.core.crypto

import java.math.BigInteger
import java.security.MessageDigest

/**
 * ky-primitives' shared v1 safety number (`kt/safetynumber.go`), the one Chat web shows:
 * SHA-256(domain ‖ 0x00 ‖ app ‖ 0x00 ‖ min(a,b) ‖ max(a,b)) over two 32-byte master
 * fingerprints, as the digest mod 10^60 in twelve groups of five digits. Both people get the same
 * number; a substituted key on either side changes it. `test/resources/kt/safety-number.json`
 * holds the upstream vectors.
 */
object SafetyNumber {
    const val DOMAIN = "ky-kt/safety-number/v1"
    const val APP = "kymessages"
    private val APPS = setOf("kymessages", "kynotes", "kydrive", "kypost")
    private val TEN_TO_60 = BigInteger.TEN.pow(60)

    /** The digits for two lowercase-hex fingerprints, in either order. */
    fun digits(aHex: String, bHex: String, app: String = APP): String {
        val a = fingerprint(aHex)
        val b = fingerprint(bHex)
        require(app in APPS && !a.contentEquals(b)) { INPUT }
        val (lo, hi) = if (compare(a, b) <= 0) a to b else b to a
        val md = MessageDigest.getInstance("SHA-256")
        md.update("$DOMAIN\u0000$app\u0000".toByteArray(Charsets.UTF_8))
        md.update(lo)
        md.update(hi)
        val n = BigInteger(1, md.digest()).mod(TEN_TO_60).toString().padStart(60, '0')
        return n.chunked(5).joinToString(" ")
    }

    private const val INPUT = "safety number needs a known app and two distinct 32-byte fingerprints"

    private fun fingerprint(hex: String): ByteArray {
        require(hex.length == 64 && hex.all { it in '0'..'9' || it in 'a'..'f' }) { INPUT }
        return ByteArray(32) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private fun compare(a: ByteArray, b: ByteArray): Int {
        for (i in a.indices) {
            val c = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (c != 0) return c
        }
        return 0
    }
}
