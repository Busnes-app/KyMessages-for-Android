package org.kysecurity.messages.storage

import android.content.Context
import androidx.annotation.CheckResult
import androidx.core.util.AtomicFile
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStorage
import org.kysecurity.messages.core.crypto.MessageVersion
import org.kysecurity.messages.core.crypto.PartedCryptoStore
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
 * vodozemac pickle key, the E2EE state with its room keys in parts ([PartedCryptoStore]), and an
 * incremental encrypted replay-index journal under `filesDir/e2ee/`.
 */
class AndroidCryptoStorage(
    context: Context,
    origin: String,
    userId: String,
    storageNamespace: String = "",
) : CryptoStorage {
    private val dir = File(context.applicationContext.filesDir, "e2ee").apply { if (mkdirs()) AtomicFileOps.syncParentDir(this) }
    private val accountHash = accountHash(origin, userId)
    private val filePrefix = filePrefix(origin, userId, storageNamespace)
    private val stateFile = File(dir, "$filePrefix${PartedCryptoStore.ROOT}")
    private val keyFile = File(dir, "$filePrefix.picklekey.sealed")
    private val seenFile = File(dir, "$filePrefix.seen.log")
    private val onlyHereFile = File(dir, "$filePrefix$ONLY_HERE_SUFFIX")
    private val cipher = KeystoreCipher(keyAlias(origin, userId, storageNamespace))
    private val aadScope = if (storageNamespace.isBlank()) accountHash else "$storageNamespace/$accountHash"
    private val keyAad = "org.kysecurity.messages/e2ee-pickle-key/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val seenAad = "org.kysecurity.messages/e2ee-seen/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val random = SecureRandom()
    private val store = PartedCryptoStore(dir, filePrefix, aadScope, cipher::seal, cipher::open)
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
    override fun load(): CryptoSnapshot = store.load().also {
        // None yet from an earlier version, or one an interrupted save left.
        if (stateFile.exists()) runCatching { setKeysOnlyHere(onlyHereFile, it.hasKeysOnlyHere) }
    }

    @Synchronized
    override fun save(snapshot: CryptoSnapshot) =
        markKeysOnlyHere(onlyHereFile, snapshot.hasKeysOnlyHere) { store.save(snapshot) }

    @Synchronized
    override fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) = store.saveBeside(snapshot, change)

    @Synchronized
    override fun isCurrent(snapshot: CryptoSnapshot): Boolean = store.isCurrent(snapshot)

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
        // The state first: without its pickle key it couldn't be opened any more.
        store.clear()
        AtomicFile(keyFile).delete()
        File("${keyFile.path}.tmp").delete()
        onlyHereFile.delete()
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
            return File(dir, "$prefix${PartedCryptoStore.ROOT}").exists() ||
                File(dir, "$prefix.picklekey.sealed").exists() ||
                dir.list().orEmpty().any { it.startsWith("$prefix${PartedCryptoStore.PART}") }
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
            // By name, so that parts and leftovers of a stopped write go as well.
            val listed = dir.listFiles { f -> f.name.startsWith("$prefix.") }
            var ok = listed != null || !dir.exists()
            val targets = listed.orEmpty()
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
