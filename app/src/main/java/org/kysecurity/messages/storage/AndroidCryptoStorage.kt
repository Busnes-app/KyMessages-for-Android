package org.kysecurity.messages.storage

import android.content.Context
import androidx.annotation.CheckResult
import androidx.core.util.AtomicFile
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStorage
import org.kysecurity.messages.core.crypto.MessageVersion
import org.kysecurity.messages.core.crypto.SealedReplayJournal
import org.kysecurity.messages.core.session.AtomicFileOps
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Android Keystore AES-256-GCM backed storage for one `(origin, userId)` E2EE state.
 * Reuses [KeystoreCipher] (StrongBox when available, TEE otherwise) to seal the 32-byte
 * vodozemac pickle key, the serialized E2EE state snapshot, and an incremental encrypted
 * replay-index journal under `filesDir/e2ee/`.
 */
class AndroidCryptoStorage(
    context: Context,
    origin: String,
    userId: String,
    storageNamespace: String = "",
) : CryptoStorage {
    private val dir = File(context.applicationContext.filesDir, "e2ee").apply { mkdirs() }
    private val accountHash = accountHash(origin, userId)
    private val filePrefix = filePrefix(origin, userId, storageNamespace)
    private val stateFile = File(dir, "$filePrefix.state.sealed")
    private val keyFile = File(dir, "$filePrefix.picklekey.sealed")
    private val seenFile = File(dir, "$filePrefix.seen.log")
    private val onlyHereFile = File(dir, "$filePrefix$ONLY_HERE_SUFFIX")
    private val cipher = KeystoreCipher(keyAlias(origin, userId, storageNamespace))
    private val aadScope = if (storageNamespace.isBlank()) accountHash else "$storageNamespace/$accountHash"
    private val stateAad = "org.kysecurity.messages/e2ee-state/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val keyAad = "org.kysecurity.messages/e2ee-pickle-key/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val seenAad = "org.kysecurity.messages/e2ee-seen/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val random = SecureRandom()
    private val seenJournal = SealedReplayJournal(
        file = seenFile,
        seal = { cipher.seal(it, seenAad) },
        open = { cipher.open(it, seenAad) },
    )

    @Synchronized
    override fun pickleKey(): ByteArray {
        val existing = try {
            AtomicFile(keyFile).readFully()
        } catch (_: FileNotFoundException) {
            null
        }
        if (existing != null) {
            val raw = cipher.open(existing, keyAad)
            if (raw.size == 32) return raw
        }
        val fresh = ByteArray(32).also { random.nextBytes(it) }
        writeAtomic(keyFile, cipher.seal(fresh, keyAad))
        return fresh
    }

    @Synchronized
    override fun load(): CryptoSnapshot {
        val sealed = try {
            AtomicFile(stateFile).readFully()
        } catch (_: FileNotFoundException) {
            return CryptoSnapshot()
        }
        val raw = cipher.open(sealed, stateAad)
        return try {
            CryptoSnapshot.fromJsonString(String(raw, StandardCharsets.UTF_8)).also {
                // None yet from an earlier version, or one an interrupted save left.
                runCatching { setKeysOnlyHere(onlyHereFile, it.hasKeysOnlyHere) }
            }
        } finally {
            raw.fill(0)
        }
    }

    @Synchronized
    override fun save(snapshot: CryptoSnapshot) {
        val plaintext = snapshot.toJsonString().toByteArray(StandardCharsets.UTF_8)
        try {
            markKeysOnlyHere(onlyHereFile, snapshot.hasKeysOnlyHere) {
                writeAtomic(stateFile, cipher.seal(plaintext, stateAad))
            }
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    override fun seenOwner(slot: String): String? = seenJournal.ownerOf(slot)

    @Synchronized
    override fun shownVersion(key: String): MessageVersion? = seenJournal.versionOf(key)

    @Synchronized
    override fun recordShown(slot: String, messageId: String, key: String?, version: MessageVersion?) {
        seenJournal.record(slot, messageId, key, version)
    }

    @Synchronized
    override fun clear() {
        AtomicFile(stateFile).delete()
        AtomicFile(keyFile).delete()
        onlyHereFile.delete()
        listOf(stateFile, keyFile).forEach { File("${it.path}.tmp").delete() }
        seenJournal.clear()
    }

    /**
     * Writes [bytes] durably: syncs the temporary file to storage before atomically replacing
     * [target]. Throws if [target] was not replaced, and leaves the previous file as it was.
     */
    private fun writeAtomic(target: File, bytes: ByteArray) {
        // A `.bak` of an older version would be read before the file written here.
        val backup = File("${target.path}.bak")
        if (backup.exists()) AtomicFileOps.moveReplacing(backup, target)
        if (!AtomicFileOps.writeAtomically(target, bytes)) throw IOException("Could not replace ${target.name}.")
    }

    companion object {
        /** "1": some room keys are stored nowhere else, "0": none are. Readable while the keys are locked. */
        private const val ONLY_HERE_SUFFIX = ".only-here"

        /** "1" is set before [save] and "0" after it, so an interrupted save asks once too often, never too rarely. */
        internal fun markKeysOnlyHere(mark: File, onlyHere: Boolean, save: () -> Unit) {
            // Without a mark a sign-out asks as well.
            if (onlyHere && runCatching { setKeysOnlyHere(mark, true) }.isFailure && !mark.delete() && mark.exists()) {
                throw IOException("Could not mark ${mark.name}.")
            }
            save()
            if (!onlyHere) runCatching { setKeysOnlyHere(mark, false) }
        }

        private fun setKeysOnlyHere(mark: File, onlyHere: Boolean) {
            val text = if (onlyHere) "1" else "0"
            if (mark.exists() && mark.readText() == text) return
            FileOutputStream(mark).use {
                it.write(text.toByteArray())
                it.fd.sync()
            }
        }

        /**
         * Whether erasing this account's stores may delete room keys that no backup has. A store
         * without a mark is from an earlier version, and can't be read while the keys are locked.
         */
        fun hasKeysOnlyHere(
            filesDir: File,
            origin: String,
            userId: String,
            storageNamespace: String = "",
        ): Boolean {
            val mark = File(File(filesDir, "e2ee"), filePrefix(origin, userId, storageNamespace) + ONLY_HERE_SUFFIX)
            return if (mark.exists()) mark.readText() != "0" else hasStoredData(filesDir, origin, userId, storageNamespace)
        }

        fun accountHash(origin: String, userId: String): String = MessageDigest.getInstance("SHA-256")
            .digest("$origin\n$userId".toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

        fun filePrefix(origin: String, userId: String, storageNamespace: String = ""): String {
            val ns = storageNamespace.trim()
            val hash = accountHash(origin, userId)
            return if (ns.isEmpty()) hash else "${ns}_$hash"
        }

        fun keyAlias(origin: String, userId: String, storageNamespace: String = ""): String {
            val ns = storageNamespace.trim()
            val hash = accountHash(origin, userId)
            return if (ns.isEmpty()) {
                "org.kysecurity.messages.e2ee.v1.$hash"
            } else {
                "org.kysecurity.messages.e2ee.$ns.v1.$hash"
            }
        }

        fun hasStoredData(
            filesDir: File,
            origin: String,
            userId: String,
            storageNamespace: String = "",
        ): Boolean {
            val prefix = filePrefix(origin, userId, storageNamespace)
            val dir = File(filesDir, "e2ee")
            return File(dir, "$prefix.state.sealed").exists() ||
                File(dir, "$prefix.picklekey.sealed").exists()
        }

        @CheckResult
        internal fun wipeVerifiedAt(
            filesDir: File,
            origin: String,
            userId: String,
            storageNamespace: String = "",
            deleteKeyAlias: (String) -> Unit,
            hasKeyAlias: (String) -> Boolean,
        ): Boolean {
            val prefix = filePrefix(origin, userId, storageNamespace)
            val dir = File(filesDir, "e2ee")
            val targets = listOf(
                "$prefix.state.sealed",
                "$prefix.state.sealed.tmp",
                "$prefix.state.sealed.new",
                "$prefix.state.sealed.bak",
                "$prefix.picklekey.sealed",
                "$prefix.picklekey.sealed.tmp",
                "$prefix.picklekey.sealed.new",
                "$prefix.picklekey.sealed.bak",
                "$prefix.seen.log",
                "$prefix$ONLY_HERE_SUFFIX",
            ).map { File(dir, it) }
            var ok = true
            for (f in targets) {
                if (f.exists()) {
                    val deleted = runCatching { f.delete() }.getOrDefault(false)
                    if (!deleted || f.exists()) ok = false
                }
            }
            val alias = keyAlias(origin, userId, storageNamespace)
            val aliasDeleted = runCatching { deleteKeyAlias(alias) }.isSuccess
            val aliasStillPresent = runCatching { hasKeyAlias(alias) }.getOrDefault(true)
            if (!aliasDeleted || aliasStillPresent) ok = false
            return ok
        }

        internal fun wipeAt(
            filesDir: File,
            origin: String,
            userId: String,
            deleteKeyAlias: (String) -> Unit,
        ) {
            check(
                wipeVerifiedAt(
                    filesDir = filesDir,
                    origin = origin,
                    userId = userId,
                    storageNamespace = "",
                    deleteKeyAlias = deleteKeyAlias,
                    hasKeyAlias = { false },
                ),
            ) { "Failed to verify crypto storage wipe." }
        }

        @CheckResult
        fun wipeVerified(
            context: Context,
            origin: String,
            userId: String,
            storageNamespace: String = "",
        ): Boolean = wipeVerifiedAt(
            filesDir = context.applicationContext.filesDir,
            origin = origin,
            userId = userId,
            storageNamespace = storageNamespace,
            deleteKeyAlias = { alias -> KeystoreCipher(alias).deleteKey() },
            hasKeyAlias = { alias -> KeystoreCipher(alias).hasKey() },
        )

        fun wipe(context: Context, origin: String, userId: String, storageNamespace: String = "") {
            check(wipeVerified(context, origin, userId, storageNamespace)) {
                "Failed to verify crypto storage wipe."
            }
        }
    }
}
