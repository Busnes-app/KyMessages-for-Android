package org.kysecurity.messages.core.keyring

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

enum class KeyringErrorCode {
    INVALID_TRANSCRIPT,
    INVALID_AUTHORIZE_URL,
    INVALID_FRAGMENT,
    DOWNGRADE_REFUSED,
    DECRYPT_FAILED,
    BINDING_EXPIRED,
    CODE_EXPIRED,
    SEED_MISSING,
    CONTINUED_WITHOUT_KEY,
    UNAVAILABLE,
}

class KeyringException(
    val code: KeyringErrorCode,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Hand-written canonical JSON array serializer matching KyIdentity's `web/src/keyringCrypto.ts`
 * (`JSON.stringify` UTF-8) and `ky-primitives/keyringhandoff.MarshalTranscript`:
 * - Escapes ONLY `"`, `\`, and U+0000..U+001F (`\b`, `\f`, `\n`, `\r`, `\t`, lowercase `\u00xx`).
 * - NEVER escapes `/`, `&`, `<`, `>`, non-ASCII UTF-8, U+2028, or U+2029 (unlike `org.json.JSONArray`
 *   which escapes `/` as `\/`, or Go's `encoding/json.Marshal` which escapes `<`, `>`, `&`).
 * - Rejects any unpaired UTF-16 surrogate (`0xD800..0xDFFF`) with [KeyringErrorCode.INVALID_TRANSCRIPT].
 */
object CanonicalTranscript {
    private val HANDOFF_INFO_PREFIX = "kyidentity/keyring-handoff/2\u0000".toByteArray(StandardCharsets.UTF_8)
    private val HEX_LOWER = "0123456789abcdef".toCharArray()

    fun hasLoneSurrogate(s: String): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length || !Character.isLowSurrogate(s[i + 1])) return true
                i += 2
            } else if (Character.isLowSurrogate(c)) {
                return true
            } else {
                i++
            }
        }
        return false
    }

    fun requireValidString(s: String) {
        if (hasLoneSurrogate(s)) {
            throw KeyringException(KeyringErrorCode.INVALID_TRANSCRIPT, "Transcript contains an unpaired UTF-16 surrogate.")
        }
    }

    fun marshal(parts: List<Any>): ByteArray {
        val out = ByteArrayOutputStream(256)
        out.write('['.code)
        for (idx in parts.indices) {
            if (idx > 0) out.write(','.code)
            when (val part = parts[idx]) {
                is String -> writeCanonicalString(out, part)
                is Int -> out.write(part.toString().toByteArray(StandardCharsets.US_ASCII))
                is Long -> out.write(part.toString().toByteArray(StandardCharsets.US_ASCII))
                else -> throw KeyringException(
                    KeyringErrorCode.INVALID_TRANSCRIPT,
                    "Unsupported transcript field type: ${part::class.java.simpleName}",
                )
            }
        }
        out.write(']'.code)
        return out.toByteArray()
    }

    fun handoffTranscript(
        binding: KeyringBinding,
        keyVersion: Int,
        keyringVersion: String,
    ): Pair<ByteArray, ByteArray> {
        if (keyVersion < 1 || keyringVersion.isEmpty()) {
            throw KeyringException(KeyringErrorCode.INVALID_TRANSCRIPT, "Invalid key or keyring version.")
        }
        val aad = marshal(
            listOf(
                "ky-keyring/1",
                "handoff-xwing/2",
                binding.issuer,
                binding.orgId,
                binding.userId,
                keyringVersion,
                binding.clientId,
                keyVersion,
                binding.code,
                binding.redirectUri,
                binding.keyringPk,
                binding.nonce,
            ),
        )
        val info = ByteArray(HANDOFF_INFO_PREFIX.size + aad.size)
        System.arraycopy(HANDOFF_INFO_PREFIX, 0, info, 0, HANDOFF_INFO_PREFIX.size)
        System.arraycopy(aad, 0, info, HANDOFF_INFO_PREFIX.size, aad.size)
        return info to aad
    }

    private fun writeCanonicalString(out: ByteArrayOutputStream, s: String) {
        requireValidString(s)
        out.write('"'.code)
        var i = 0
        while (i < s.length) {
            val ch = s[i]
            val code = ch.code
            if (code < 0x80) {
                when (ch) {
                    '"' -> {
                        out.write('\\'.code)
                        out.write('"'.code)
                    }
                    '\\' -> {
                        out.write('\\'.code)
                        out.write('\\'.code)
                    }
                    '\b' -> {
                        out.write('\\'.code)
                        out.write('b'.code)
                    }
                    '\u000C' -> {
                        out.write('\\'.code)
                        out.write('f'.code)
                    }
                    '\n' -> {
                        out.write('\\'.code)
                        out.write('n'.code)
                    }
                    '\r' -> {
                        out.write('\\'.code)
                        out.write('r'.code)
                    }
                    '\t' -> {
                        out.write('\\'.code)
                        out.write('t'.code)
                    }
                    else -> {
                        if (code < 0x20) {
                            out.write('\\'.code)
                            out.write('u'.code)
                            out.write('0'.code)
                            out.write('0'.code)
                            out.write(HEX_LOWER[(code ushr 4) and 0x0F].code)
                            out.write(HEX_LOWER[code and 0x0F].code)
                        } else {
                            out.write(code)
                        }
                    }
                }
                i++
            } else {
                val cp = s.codePointAt(i)
                val step = Character.charCount(cp)
                writeUtf8CodePoint(out, cp)
                i += step
            }
        }
        out.write('"'.code)
    }

    private fun writeUtf8CodePoint(out: ByteArrayOutputStream, cp: Int) {
        when {
            cp < 0x800 -> {
                out.write(0xC0 or (cp ushr 6))
                out.write(0x80 or (cp and 0x3F))
            }
            cp < 0x10000 -> {
                out.write(0xE0 or (cp ushr 12))
                out.write(0x80 or ((cp ushr 6) and 0x3F))
                out.write(0x80 or (cp and 0x3F))
            }
            else -> {
                out.write(0xF0 or (cp ushr 18))
                out.write(0x80 or ((cp ushr 12) and 0x3F))
                out.write(0x80 or ((cp ushr 6) and 0x3F))
                out.write(0x80 or (cp and 0x3F))
            }
        }
    }
}
