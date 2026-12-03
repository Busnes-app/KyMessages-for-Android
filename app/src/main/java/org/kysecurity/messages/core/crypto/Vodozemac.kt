package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import java.io.Closeable
import java.util.concurrent.atomic.AtomicLong

/**
 * Low-level JNI declarations backed by `native/kymessages-crypto` (`vodozemac = "=0.11.2"`).
 *
 * JVM unit tests supply `-Dkymessages.crypto.lib=/abs/path/to/libkymessages_crypto.so`;
 * Android loads `libkymessages_crypto.so` from the APK's `jniLibs/<abi>/`.
 */
internal object VodozemacNative {
    @Volatile
    private var loaded = false

    fun ensureLoaded() {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val explicitPath = System.getProperty("kymessages.crypto.lib")
            if (!explicitPath.isNullOrBlank()) {
                System.load(explicitPath)
            } else {
                System.loadLibrary("kymessages_crypto")
            }
            loaded = true
        }
    }

    @JvmStatic external fun verifyEd25519(key: String, message: String, signature: String): Boolean

    @JvmStatic external fun accountNew(): Long
    @JvmStatic external fun accountFromPickle(pickle: String, key: ByteArray): Long
    @JvmStatic external fun accountDestroy(handle: Long)
    @JvmStatic external fun accountPickle(handle: Long, key: ByteArray): String
    @JvmStatic external fun accountEd25519(handle: Long): String
    @JvmStatic external fun accountCurve25519(handle: Long): String
    @JvmStatic external fun accountSign(handle: Long, message: String): String
    @JvmStatic external fun accountMaxOneTimeKeys(handle: Long): Int
    @JvmStatic external fun accountGenerateOneTimeKeys(handle: Long, count: Int)
    @JvmStatic external fun accountOneTimeKeysJson(handle: Long): String
    @JvmStatic external fun accountGenerateFallbackKey(handle: Long)
    @JvmStatic external fun accountFallbackKeyJson(handle: Long): String
    @JvmStatic external fun accountMarkKeysAsPublished(handle: Long)
    @JvmStatic external fun accountCreateOutboundSession(handle: Long, identityKey: String, oneTimeKey: String): Long
    @JvmStatic external fun accountCreateInboundSession(handle: Long, identityKey: String, ciphertext: String): String

    @JvmStatic external fun sessionFromPickle(pickle: String, key: ByteArray): Long
    @JvmStatic external fun sessionDestroy(handle: Long)
    @JvmStatic external fun sessionPickle(handle: Long, key: ByteArray): String
    @JvmStatic external fun sessionId(handle: Long): String
    @JvmStatic external fun sessionEncrypt(handle: Long, plaintext: String): String
    @JvmStatic external fun sessionDecrypt(handle: Long, messageType: Int, ciphertext: String): String

    @JvmStatic external fun groupSessionNew(): Long
    @JvmStatic external fun groupSessionFromPickle(pickle: String, key: ByteArray): Long
    @JvmStatic external fun groupSessionDestroy(handle: Long)
    @JvmStatic external fun groupSessionPickle(handle: Long, key: ByteArray): String
    @JvmStatic external fun groupSessionId(handle: Long): String
    @JvmStatic external fun groupSessionMessageIndex(handle: Long): Long
    @JvmStatic external fun groupSessionKey(handle: Long): String
    @JvmStatic external fun groupSessionEncrypt(handle: Long, plaintext: String): String

    @JvmStatic external fun inboundGroupSessionNew(sessionKey: String): Long
    @JvmStatic external fun inboundGroupSessionImport(exportedKey: String): Long
    @JvmStatic external fun inboundGroupSessionFromPickle(pickle: String, key: ByteArray): Long
    @JvmStatic external fun inboundGroupSessionDestroy(handle: Long)
    @JvmStatic external fun inboundGroupSessionPickle(handle: Long, key: ByteArray): String
    @JvmStatic external fun inboundGroupSessionId(handle: Long): String
    @JvmStatic external fun inboundGroupSessionFirstKnownIndex(handle: Long): Long
    @JvmStatic external fun inboundGroupSessionExportAtFirstKnownIndex(handle: Long): String
    @JvmStatic external fun inboundGroupSessionDecrypt(handle: Long, ciphertext: String): String
}

object Vodozemac {
    fun verifyEd25519(key: String, message: String, signature: String): Boolean {
        VodozemacNative.ensureLoaded()
        return VodozemacNative.verifyEd25519(key, message, signature)
    }
}

data class OlmCiphertext(val type: Int, val ciphertext: String)

data class InboundOlmResult(val session: VodozemacSession, val plaintext: String)

data class DecryptedMegolm(val plaintext: String, val messageIndex: Long)

class VodozemacAccount private constructor(rawHandle: Long) : Closeable {
    private val handle = AtomicLong(rawHandle)

    private fun requireHandle(): Long = handle.get().also {
        check(it != 0L) { "VodozemacAccount is closed" }
    }

    val ed25519: String get() = VodozemacNative.accountEd25519(requireHandle())
    val curve25519: String get() = VodozemacNative.accountCurve25519(requireHandle())
    val maxOneTimeKeys: Int get() = VodozemacNative.accountMaxOneTimeKeys(requireHandle())

    fun pickle(key: ByteArray): String = VodozemacNative.accountPickle(requireHandle(), key)

    fun sign(message: String): String = VodozemacNative.accountSign(requireHandle(), message)

    fun generateOneTimeKeys(count: Int) {
        VodozemacNative.accountGenerateOneTimeKeys(requireHandle(), count)
    }

    fun oneTimeKeys(): Map<String, String> = parseStringMap(VodozemacNative.accountOneTimeKeysJson(requireHandle()))

    fun generateFallbackKey() {
        VodozemacNative.accountGenerateFallbackKey(requireHandle())
    }

    fun fallbackKey(): Map<String, String> = parseStringMap(VodozemacNative.accountFallbackKeyJson(requireHandle()))

    fun markKeysAsPublished() {
        VodozemacNative.accountMarkKeysAsPublished(requireHandle())
    }

    fun createOutboundSession(identityKey: String, oneTimeKey: String): VodozemacSession =
        VodozemacSession.fromHandle(VodozemacNative.accountCreateOutboundSession(requireHandle(), identityKey, oneTimeKey))

    fun createInboundSession(identityKey: String, ciphertext: String): InboundOlmResult {
        val json = JSONObject(VodozemacNative.accountCreateInboundSession(requireHandle(), identityKey, ciphertext))
        return InboundOlmResult(
            session = VodozemacSession.fromHandle(json.getLong("session_handle")),
            plaintext = json.getString("plaintext"),
        )
    }

    override fun close() {
        val h = handle.getAndSet(0L)
        if (h != 0L) VodozemacNative.accountDestroy(h)
    }

    companion object {
        fun create(): VodozemacAccount {
            VodozemacNative.ensureLoaded()
            return VodozemacAccount(VodozemacNative.accountNew())
        }

        fun fromPickle(pickle: String, key: ByteArray): VodozemacAccount {
            VodozemacNative.ensureLoaded()
            return VodozemacAccount(VodozemacNative.accountFromPickle(pickle, key))
        }

        private fun parseStringMap(json: String): Map<String, String> {
            val obj = JSONObject(json)
            val out = LinkedHashMap<String, String>()
            for (k in obj.keys()) {
                out[k] = obj.getString(k)
            }
            return out
        }
    }
}

class VodozemacSession private constructor(rawHandle: Long) : Closeable {
    private val handle = AtomicLong(rawHandle)

    private fun requireHandle(): Long = handle.get().also {
        check(it != 0L) { "VodozemacSession is closed" }
    }

    val sessionId: String get() = VodozemacNative.sessionId(requireHandle())

    fun pickle(key: ByteArray): String = VodozemacNative.sessionPickle(requireHandle(), key)

    fun encrypt(plaintext: String): OlmCiphertext {
        val json = JSONObject(VodozemacNative.sessionEncrypt(requireHandle(), plaintext))
        return OlmCiphertext(
            type = json.getInt("type"),
            ciphertext = json.getString("ciphertext"),
        )
    }

    fun decrypt(messageType: Int, ciphertext: String): String =
        VodozemacNative.sessionDecrypt(requireHandle(), messageType, ciphertext)

    override fun close() {
        val h = handle.getAndSet(0L)
        if (h != 0L) VodozemacNative.sessionDestroy(h)
    }

    companion object {
        internal fun fromHandle(handle: Long): VodozemacSession = VodozemacSession(handle)

        fun fromPickle(pickle: String, key: ByteArray): VodozemacSession {
            VodozemacNative.ensureLoaded()
            return VodozemacSession(VodozemacNative.sessionFromPickle(pickle, key))
        }
    }
}

class VodozemacGroupSession private constructor(rawHandle: Long) : Closeable {
    private val handle = AtomicLong(rawHandle)

    private fun requireHandle(): Long = handle.get().also {
        check(it != 0L) { "VodozemacGroupSession is closed" }
    }

    val sessionId: String get() = VodozemacNative.groupSessionId(requireHandle())
    val messageIndex: Long get() = VodozemacNative.groupSessionMessageIndex(requireHandle())
    val sessionKey: String get() = VodozemacNative.groupSessionKey(requireHandle())

    fun pickle(key: ByteArray): String = VodozemacNative.groupSessionPickle(requireHandle(), key)

    fun encrypt(plaintext: String): String = VodozemacNative.groupSessionEncrypt(requireHandle(), plaintext)

    override fun close() {
        val h = handle.getAndSet(0L)
        if (h != 0L) VodozemacNative.groupSessionDestroy(h)
    }

    companion object {
        fun create(): VodozemacGroupSession {
            VodozemacNative.ensureLoaded()
            return VodozemacGroupSession(VodozemacNative.groupSessionNew())
        }

        fun fromPickle(pickle: String, key: ByteArray): VodozemacGroupSession {
            VodozemacNative.ensureLoaded()
            return VodozemacGroupSession(VodozemacNative.groupSessionFromPickle(pickle, key))
        }
    }
}

class VodozemacInboundGroupSession private constructor(rawHandle: Long) : Closeable {
    private val handle = AtomicLong(rawHandle)

    private fun requireHandle(): Long = handle.get().also {
        check(it != 0L) { "VodozemacInboundGroupSession is closed" }
    }

    val sessionId: String get() = VodozemacNative.inboundGroupSessionId(requireHandle())
    val firstKnownIndex: Long get() = VodozemacNative.inboundGroupSessionFirstKnownIndex(requireHandle())

    fun pickle(key: ByteArray): String = VodozemacNative.inboundGroupSessionPickle(requireHandle(), key)

    fun exportAtFirstKnownIndex(): String =
        VodozemacNative.inboundGroupSessionExportAtFirstKnownIndex(requireHandle())

    fun decrypt(ciphertext: String): DecryptedMegolm {
        val json = JSONObject(VodozemacNative.inboundGroupSessionDecrypt(requireHandle(), ciphertext))
        return DecryptedMegolm(
            plaintext = json.getString("plaintext"),
            messageIndex = json.getLong("message_index"),
        )
    }

    override fun close() {
        val h = handle.getAndSet(0L)
        if (h != 0L) VodozemacNative.inboundGroupSessionDestroy(h)
    }

    companion object {
        fun fromSessionKey(sessionKey: String): VodozemacInboundGroupSession {
            VodozemacNative.ensureLoaded()
            return VodozemacInboundGroupSession(VodozemacNative.inboundGroupSessionNew(sessionKey))
        }

        fun importExported(exportedKey: String): VodozemacInboundGroupSession {
            VodozemacNative.ensureLoaded()
            return VodozemacInboundGroupSession(VodozemacNative.inboundGroupSessionImport(exportedKey))
        }

        fun fromPickle(pickle: String, key: ByteArray): VodozemacInboundGroupSession {
            VodozemacNative.ensureLoaded()
            return VodozemacInboundGroupSession(VodozemacNative.inboundGroupSessionFromPickle(pickle, key))
        }
    }
}
