package org.kysecurity.messages.core.crypto

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.session.AtomicFileOps
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlin.reflect.KMutableProperty1

/** Keys that are in the store can't be read now. Never to be taken for "no keys". */
open class CryptoStoreUnreadableException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** The store is there but not whole: a part is missing, damaged, older or not of this store. */
class CryptoStoreDamagedException(message: String, cause: Throwable? = null) : CryptoStoreUnreadableException(message, cause)

/** The steps in which [PartedCryptoStore] changes files, one at a time, so that tests can stop after each. */
internal interface StoreFiles {
    /** Writes a new file and syncs it. */
    fun create(file: File, bytes: ByteArray)

    /** Throws if what was created or moved beside [of] may not be on disk. */
    fun syncDir(of: File)

    fun move(from: File, to: File)

    fun delete(file: File)

    object Disk : StoreFiles {
        override fun create(file: File, bytes: ByteArray) = FileOutputStream(file).use {
            it.write(bytes)
            it.fd.sync()
        }

        override fun syncDir(of: File) = AtomicFileOps.syncParentDirOrThrow(of)

        override fun move(from: File, to: File) = AtomicFileOps.moveReplacing(from, to)

        override fun delete(file: File) {
            file.delete()
        }
    }
}

/**
 * The E2EE state of one account, with the room keys in up to [BUCKETS] files of their own, so that a save
 * writes only what changed and a load reads no room keys.
 *
 * `<prefix>.state.sealed` is the root: everything but the room keys, and the name, length and digest of
 * each part. A save writes the changed parts under new names, then replaces the root in one step, and only
 * then deletes the parts it replaced. So whenever it stops, the root and the parts it names belong together:
 * all of the old state or all of the new one. A part that isn't exactly the one the root names is refused.
 *
 * A room key's file follows from a digest over the key and a random [Generation.salt], so nobody outside
 * can choose keys that all end up in one file.
 *
 * Earlier versions kept everything in the root file. [load] moves such a file over: it stays as it is until
 * the new root and its parts have been read back and compared. An earlier version can't open the new root.
 */
internal class PartedCryptoStore(
    private val dir: File,
    private val prefix: String,
    private val scope: String,
    private val seal: (plain: ByteArray, aad: ByteArray) -> ByteArray,
    private val open: (sealed: ByteArray, aad: ByteArray) -> ByteArray,
    private val files: StoreFiles = StoreFiles.Disk,
) {
    /** One part as the root names it. [content] is the digest of what is in it, for the lists only. */
    private class Ref(
        val name: String,
        val length: Long,
        val digest: String,
        val inbound: Int,
        val covers: Int,
        val content: String,
        /** How many of [inbound] are [InboundRoomSession.onlyHere]. Null in a root of an earlier version, until the part is read. */
        @Volatile var inboundOnlyHere: Int?,
        /** The same for [covers]. */
        @Volatile var coversOnlyHere: Int?,
    )

    private class Bucket(val inbound: Map<String, InboundRoomSession>, val covers: Map<String, InboundRoomSession>) {
        val size get() = inbound.size + covers.size
    }

    /** The buckets read or written last, by part name, up to [KEPT_KEYS] keys. Goes away with its snapshot. */
    private class Kept {
        private val buckets = LinkedHashMap<String, Bucket>(16, 0.75f, true)
        private var keys = 0

        operator fun get(name: String): Bucket? = buckets[name]

        operator fun set(name: String, bucket: Bucket) {
            remove(name)
            buckets[name] = bucket
            keys += bucket.size
            while (keys > KEPT_KEYS && buckets.size > 1) remove(buckets.keys.first())
        }

        fun remove(name: String) {
            buckets.remove(name)?.let { keys -= it.size }
        }
    }

    /** What one root names. Never changes; a save makes the next one. */
    private inner class Generation(
        val rootDigest: String,
        val salt: String,
        val parts: Map<Int, Ref>,
        val lists: Ref?,
        val kept: Kept,
    ) {
        val inbound = View(this, { it.inbound }, Ref::inboundOnlyHere, { it.inbound })
        val covers = View(this, { it.covers }, Ref::coversOnlyHere, { it.covers })
        val names get() = named(parts, lists)

        fun read(bucket: Int): Bucket = synchronized(lock) {
            val ref = parts[bucket] ?: return NOTHING
            // A later save, or something else, may have taken the file away.
            if (partFile(ref.name).length() != ref.length) throw damaged(ref)
            kept[ref.name] ?: readBucket(ref).also { kept[ref.name] = it }
        }
    }

    private inner class View(
        val generation: Generation,
        val count: (Ref) -> Int,
        val onlyHereCount: KMutableProperty1<Ref, Int?>,
        val pick: (Bucket) -> Map<String, InboundRoomSession>,
    ) : RoomKeyBuckets {
        override val size get() = BUCKETS

        override fun bucketOf(key: String) = bucketFor(generation.salt, key)

        override fun isEmpty(bucket: Int) = (generation.parts[bucket]?.let(count) ?: 0) == 0

        override fun read(bucket: Int) = if (isEmpty(bucket)) emptyMap() else pick(generation.read(bucket))

        override fun hasKeysOnlyHere(bucket: Int): Boolean {
            if (isEmpty(bucket)) return false
            val ref = generation.parts.getValue(bucket)
            val known = onlyHereCount.get(ref) ?: try {
                onlyHere(read(bucket)).also { onlyHereCount.set(ref, it) }
            } catch (_: CryptoStoreUnreadableException) {
                return true // Nobody can say that nothing would be lost.
            }
            return known > 0
        }
    }

    /** A root that is sealed but not in place yet, and what it names. */
    private class Written(val sealed: ByteArray, val salt: String, val parts: Map<Int, Ref>, val lists: Ref?)

    /** [current]: digest of the root in place, "" without one. Null: it may not be on disk yet, so nothing may rely on it. */
    private class Shared(var current: String? = null)

    private val root = File(dir, "$prefix$ROOT")
    private val next = File(dir, "$prefix$ROOT.tmp")
    private val lock = STORES.getOrPut(root.absolutePath) { Shared() }
    private val rootAad = "org.kysecurity.messages/e2ee-state/v2/$scope".toByteArray()
    private val firstRootAad = "org.kysecurity.messages/e2ee-state/v1/$scope".toByteArray()
    private val random = SecureRandom()

    /** There may be files that no root names, from a save or a move that stopped. */
    private var leftovers = true

    fun load(): CryptoSnapshot = synchronized(lock) {
        val sealed = readRoot()
        if (sealed == null) {
            // The root is written first and deleted last, so something else took it away.
            if (partNames().isNotEmpty()) throw CryptoStoreDamagedException("The key store has parts but no root.")
            if (leftovers) sweep(emptySet())
            return snapshotOf(JSONObject(), Generation("", newSalt(), emptyMap(), null, Kept()))
        }
        val (state, generation) = if (isParted(sealed)) openRoot(sealed) else moveOver(sealed)
        for (ref in generation.parts.values + listOfNotNull(generation.lists)) {
            if (partFile(ref.name).length() != ref.length) throw damaged(ref)
        }
        val snapshot = snapshotOf(state, generation)
        if (leftovers) sweep(generation.names)
        snapshot
    }

    /** Whether [snapshot] still is what the store holds, but for its own changes. */
    fun isCurrent(snapshot: CryptoSnapshot): Boolean = synchronized(lock) {
        generationOf(snapshot.inboundSessions as? RoomKeyMap)?.rootDigest == (lock.current ?: return false)
    }

    /** Stores [snapshot], but not if anything else was saved since it was read: that would be undone. */
    fun save(snapshot: CryptoSnapshot): Unit = synchronized(lock) {
        val before = readRoot()
        val inbound = snapshot.inboundSessions as? RoomKeyMap
        val covers = snapshot.backupCovers as? RoomKeyMap
        val base = generationOf(inbound)?.takeIf { generationOf(covers) === it }
        if (base?.rootDigest.orEmpty() != lock.current) throw IOException("The key store has changed since it was read.")
        // What a save left that stopped goes before this one writes, or each try would leave more.
        if (leftovers) sweep(base?.names.orEmpty())
        val swept = !leftovers
        leftovers = true
        val kept = base?.kept ?: Kept()
        val written = write(snapshot, base, kept, first = before == null)
        commit(written.sealed)
        val saved = Generation(digest(written.sealed), written.salt, written.parts, written.lists, kept)
        inbound?.saved(saved.inbound)
        covers?.saved(saved.covers)
        val replaced = base?.names.orEmpty() - saved.names
        replaced.forEach(kept::remove)
        if (swept) {
            for (name in replaced) files.delete(partFile(name))
            leftovers = replaced.any { partFile(it).exists() }
        } else {
            // Something could not be deleted before.
            sweep(saved.names)
        }
    }

    /** Stores [change] without the other changes in [snapshot], which then goes on from there. */
    fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit): Unit = synchronized(lock) {
        readRoot()
        if (!isCurrent(snapshot)) throw IOException("The key store has changed since it was read.")
        val stored = load()
        change(stored)
        save(stored)
        change(snapshot)
        (snapshot.inboundSessions as RoomKeyMap).follow((stored.inboundSessions as RoomKeyMap).stored)
        (snapshot.backupCovers as RoomKeyMap).follow((stored.backupCovers as RoomKeyMap).stored)
    }

    /** Deletes the store. Throws if a part is still there; the store is then empty, not broken. */
    fun clear(): Unit = synchronized(lock) {
        leftovers = true
        takeBackupFile()
        // Without the Keystore key there is nothing to seal with, and nothing to open either.
        if (partNames().isNotEmpty()) runCatching { commit(sealRoot(CryptoSnapshot().stateJson(), newSalt(), emptyMap(), null)) }
        sweep(emptySet())
        if (leftovers) throw IOException("Could not delete the whole key store.")
        files.delete(root)
        lock.current = null
    }

    /**
     * Writes what [snapshot] changed since [base], or all of it, and seals the root to go with it.
     * [first]: there is no root yet.
     */
    private fun write(
        snapshot: CryptoSnapshot,
        base: Generation?,
        kept: Kept,
        first: Boolean,
    ): Written {
        val salt = base?.salt ?: newSalt()
        val changed = LinkedHashMap<Int, Bucket>()
        if (base != null) {
            val inbound = snapshot.inboundSessions as RoomKeyMap
            val covers = snapshot.backupCovers as RoomKeyMap
            for (bucket in inbound.changedBuckets() + covers.changedBuckets()) {
                changed[bucket] = Bucket(inbound.current(bucket), covers.current(bucket))
            }
        } else {
            val inbound = byBucket(salt, snapshot.inboundSessions)
            val covers = byBucket(salt, snapshot.backupCovers)
            for (bucket in inbound.keys + covers.keys) {
                changed[bucket] = Bucket(inbound[bucket].orEmpty(), covers[bucket].orEmpty())
            }
        }
        val lists = if (snapshot.hasLists) snapshot.listsJson().toString().toByteArray() else null
        val listsContent = lists?.let(::digest).orEmpty()
        val sameLists = base?.lists?.takeIf { it.content == listsContent }
        val newParts = changed.values.any { it.size > 0 } || lists != null && sameLists == null
        // Parts without a root are a store that lost it, so the root comes first.
        if (first && newParts) commit(sealRoot(CryptoSnapshot().stateJson(), salt, emptyMap(), null))

        val parts = LinkedHashMap(base?.parts.orEmpty())
        for ((number, bucket) in changed) {
            if (bucket.size == 0) {
                parts.remove(number)
                continue
            }
            val content = JSONObject()
                .put("inbound", CryptoSnapshot.encodeRoomKeys(bucket.inbound))
                .put("covers", CryptoSnapshot.encodeRoomKeys(bucket.covers))
                .toString().toByteArray()
            parts[number] = writePart("b$number", content, bucket)
                .also { kept[it.name] = bucket }
        }
        val listsRef = if (lists == null) null else sameLists ?: writePart("lists", lists, NOTHING, listsContent)
        // A part has to be there before a root names it.
        if (newParts) files.syncDir(root)
        return Written(sealRoot(snapshot.stateJson(), salt, parts, listsRef), salt, parts, listsRef)
    }

    private fun writePart(kind: String, plain: ByteArray, bucket: Bucket, content: String = ""): Ref {
        val name = "$kind.${hex(ByteArray(12).also(random::nextBytes))}"
        val sealed = try {
            seal(plain, partAad(name))
        } finally {
            plain.fill(0)
        }
        files.create(partFile(name), sealed)
        return Ref(
            name, sealed.size.toLong(), digest(sealed), bucket.inbound.size, bucket.covers.size, content,
            onlyHere(bucket.inbound), onlyHere(bucket.covers),
        )
    }

    private fun sealRoot(state: JSONObject, salt: String, parts: Map<Int, Ref>, lists: Ref?): ByteArray {
        val named = JSONArray()
        for ((bucket, ref) in parts) named.put(encode(ref).put("bucket", bucket))
        val plain = JSONObject().put("state", state).put("salt", salt).put("parts", named)
            .apply { if (lists != null) put("lists", encode(lists)) }
            .toString().toByteArray()
        try {
            return byteArrayOf(PARTED) + seal(plain, rootAad)
        } finally {
            plain.fill(0)
        }
    }

    /** From here on the store is what [sealed] says. */
    private fun commit(sealed: ByteArray) {
        files.create(next, sealed)
        replaceRoot(digest(sealed))
    }

    private fun replaceRoot(digest: String) {
        lock.current = null
        files.move(next, root)
        files.syncDir(root)
        lock.current = digest
    }

    /** A `.bak` of an older version is the state before a write that stopped, and goes before the root. */
    private fun takeBackupFile() {
        val backup = File("${root.path}.bak")
        if (!backup.exists()) return
        lock.current = null
        files.move(backup, root)
    }

    private fun readRoot(): ByteArray? {
        takeBackupFile()
        if (lock.current == null) files.syncDir(root)
        val sealed = if (root.exists()) root.readBytes() else null
        lock.current = sealed?.let(::digest).orEmpty()
        return sealed
    }

    private fun openRoot(sealed: ByteArray): Pair<JSONObject, Generation> {
        val plain = open(sealed.copyOfRange(1, sealed.size), rootAad)
        val json = try {
            JSONObject(String(plain))
        } finally {
            plain.fill(0)
        }
        val named = json.getJSONArray("parts")
        val parts = LinkedHashMap<Int, Ref>()
        for (i in 0 until named.length()) named.getJSONObject(i).let { parts[it.getInt("bucket")] = decode(it) }
        val generation = Generation(digest(sealed), json.getString("salt"), parts, json.optJSONObject("lists")?.let(::decode), Kept())
        return json.getJSONObject("state") to generation
    }

    /** Moves the one file of an earlier version over. Until the last step it is as it was. */
    private fun moveOver(sealed: ByteArray): Pair<JSONObject, Generation> {
        val old = open(sealed, firstRootAad).let { plain ->
            try {
                CryptoSnapshot.fromJsonString(String(plain))
            } finally {
                plain.fill(0)
            }
        }
        sweep(emptySet())
        leftovers = true
        files.create(next, write(old, null, Kept(), first = false).sealed)
        val (state, generation) = openRoot(next.readBytes())
        if (!isSame(old, snapshotOf(state, generation))) throw IOException("The key store could not be moved over.")
        replaceRoot(generation.rootDigest)
        return state to generation
    }

    private fun isSame(old: CryptoSnapshot, new: CryptoSnapshot): Boolean =
        isSameJson(old.stateJson(), new.stateJson()) &&
            isSameJson(old.listsJson(), new.listsJson()) &&
            holdsSameKeys(old.inboundSessions, new.inboundSessions) &&
            holdsSameKeys(old.backupCovers, new.backupCovers)

    /** Walks [new] once, a bucket at a time. */
    private fun holdsSameKeys(old: Map<String, InboundRoomSession>, new: Map<String, InboundRoomSession>): Boolean {
        var found = 0
        for ((key, record) in new) {
            if (old[key] != record) return false
            found++
        }
        return found == old.size
    }

    private fun isSameJson(a: Any?, b: Any?): Boolean = when {
        a is JSONObject && b is JSONObject ->
            a.length() == b.length() && a.keys().asSequence().all { b.has(it) && isSameJson(a.get(it), b.get(it)) }
        a is JSONArray && b is JSONArray ->
            a.length() == b.length() && (0 until a.length()).all { isSameJson(a.get(it), b.get(it)) }
        else -> a == b
    }

    private fun snapshotOf(state: JSONObject, generation: Generation): CryptoSnapshot =
        CryptoSnapshot.read(state, RoomKeyMap(generation.inbound), RoomKeyMap(generation.covers)).also { snapshot ->
            generation.lists?.let { CryptoSnapshot.readLists(readPart(it), snapshot) }
        }

    private fun readBucket(ref: Ref): Bucket {
        val json = readPart(ref)
        val inbound = LinkedHashMap<String, InboundRoomSession>()
        val covers = LinkedHashMap<String, InboundRoomSession>()
        CryptoSnapshot.decodeRoomKeys(json.optJSONObject("inbound"), inbound)
        CryptoSnapshot.decodeRoomKeys(json.optJSONObject("covers"), covers)
        if (inbound.size != ref.inbound || covers.size != ref.covers) throw damaged(ref)
        return Bucket(inbound, covers)
    }

    private fun readPart(ref: Ref): JSONObject {
        val sealed = try {
            partFile(ref.name).readBytes()
        } catch (e: IOException) {
            throw damaged(ref, e)
        }
        if (digest(sealed) != ref.digest) throw damaged(ref)
        val plain = try {
            open(sealed, partAad(ref.name))
        } catch (e: Exception) {
            throw CryptoStoreUnreadableException("Part ${ref.name.substringBefore('.')} of the key store can't be opened now.", e)
        }
        try {
            return JSONObject(String(plain))
        } finally {
            plain.fill(0)
        }
    }

    private fun damaged(ref: Ref, cause: Throwable? = null) =
        CryptoStoreDamagedException("Part ${ref.name.substringBefore('.')} of the key store is missing or not the right one.", cause)

    /** Deletes every part not in [named], and what a stopped write left of a root. */
    private fun sweep(named: Set<String>) {
        val unnamed = (partNames() - named).map(::partFile) + STRAYS.map { File("${root.path}$it") }.filter { it.exists() }
        for (file in unnamed) files.delete(file)
        leftovers = unnamed.any { it.exists() }
    }

    private fun partNames(): Set<String> {
        val all = dir.list() ?: throw IOException("Could not list the key store.")
        return all.filter { it.startsWith("$prefix$PART") }.mapTo(HashSet()) { it.removePrefix("$prefix$PART") }
    }

    private fun newSalt() = hex(ByteArray(16).also(random::nextBytes))

    private fun partFile(name: String) = File(dir, "$prefix$PART$name")

    private fun partAad(name: String) = "org.kysecurity.messages/e2ee-part/v1/$scope/$name".toByteArray()

    private fun generationOf(map: RoomKeyMap?): Generation? = (map?.stored as? View)?.generation

    private fun byBucket(salt: String, keys: Map<String, InboundRoomSession>): Map<Int, Map<String, InboundRoomSession>> {
        val buckets = HashMap<Int, LinkedHashMap<String, InboundRoomSession>>()
        for ((key, record) in keys) buckets.getOrPut(bucketFor(salt, key)) { LinkedHashMap() }[key] = record
        return buckets
    }

    private fun encode(ref: Ref) = JSONObject()
        .put("name", ref.name)
        .put("length", ref.length)
        .put("digest", ref.digest)
        .put("inbound", ref.inbound)
        .put("covers", ref.covers)
        .put("content", ref.content)
        .putOpt("onlyHere", ref.inboundOnlyHere)
        .putOpt("coversOnlyHere", ref.coversOnlyHere)

    private fun decode(json: JSONObject) = Ref(
        name = json.getString("name"),
        length = json.getLong("length"),
        digest = json.getString("digest"),
        inbound = json.getInt("inbound"),
        covers = json.getInt("covers"),
        content = json.getString("content"),
        inboundOnlyHere = if (json.has("onlyHere")) json.getInt("onlyHere") else null,
        coversOnlyHere = if (json.has("coversOnlyHere")) json.getInt("coversOnlyHere") else null,
    )

    companion object {
        const val ROOT = ".state.sealed"
        const val PART = ".part."
        const val BUCKETS = 256
        private const val KEPT_KEYS = 2_000

        /** The first byte of a root that names parts. Earlier versions expect 12 there, the length of the IV. */
        private const val PARTED: Byte = 2
        private val STRAYS = listOf(".tmp", ".new")
        private val NOTHING = Bucket(emptyMap(), emptyMap())

        /** One per store, whichever instance uses it; also its lock. */
        private val STORES = ConcurrentHashMap<String, Shared>()

        private fun named(parts: Map<Int, Ref>, lists: Ref?) =
            (parts.values + listOfNotNull(lists)).mapTo(HashSet()) { it.name }

        private fun onlyHere(keys: Map<String, InboundRoomSession>) = keys.values.count { it.onlyHere }

        private fun isParted(sealed: ByteArray) = sealed.firstOrNull() == PARTED

        private fun bucketFor(salt: String, key: String): Int =
            MessageDigest.getInstance("SHA-256").digest("$salt\n$key".toByteArray())[0].toInt() and (BUCKETS - 1)

        private fun digest(bytes: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

        private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
    }
}
