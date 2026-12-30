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

/** Keys that are in the store can't be read now. Never to be taken for "no keys". */
open class CryptoStoreUnreadableException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** The store is there but not whole: a part is missing, damaged, older or not of this store. */
class CryptoStoreDamagedException(message: String, cause: Throwable? = null) : CryptoStoreUnreadableException(message, cause)

/** The steps in which [PartedCryptoStore] changes files, one at a time, so that tests can stop after each. */
internal interface StoreFiles {
    /** Writes a new file and syncs it. */
    fun create(file: File, bytes: ByteArray)

    fun syncDir(of: File)

    fun move(from: File, to: File)

    fun delete(file: File)

    object Disk : StoreFiles {
        override fun create(file: File, bytes: ByteArray) = FileOutputStream(file).use {
            it.write(bytes)
            it.fd.sync()
        }

        override fun syncDir(of: File) = AtomicFileOps.syncParentDir(of)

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
        val parts: Map<Int, Ref>,
        val lists: Ref?,
        val kept: Kept,
    ) {
        val inbound = View(this, { it.inbound }, { it.inbound })
        val covers = View(this, { it.covers }, { it.covers })
        val names get() = named(parts, lists)

        fun read(bucket: Int): Bucket = synchronized(lock) {
            val ref = parts[bucket] ?: return NOTHING
            kept[ref.name] ?: readBucket(ref).also { kept[ref.name] = it }
        }
    }

    private inner class View(
        val generation: Generation,
        val count: (Ref) -> Int,
        val pick: (Bucket) -> Map<String, InboundRoomSession>,
    ) : RoomKeyBuckets {
        override val size get() = BUCKETS

        override fun bucketOf(key: String) = bucketFor(key)

        override fun isEmpty(bucket: Int) = (generation.parts[bucket]?.let(count) ?: 0) == 0

        override fun read(bucket: Int) = if (isEmpty(bucket)) emptyMap() else pick(generation.read(bucket))
    }

    /** A root that is sealed but not in place yet, and what it names. */
    private class Written(val sealed: ByteArray, val parts: Map<Int, Ref>, val lists: Ref?)

    /** What the root in place names, so that a save doesn't have to open it. */
    private class InPlace(val rootDigest: String, val names: Set<String>)

    private val root = File(dir, "$prefix$ROOT")
    private val next = File(dir, "$prefix$ROOT.tmp")
    private val lock = LOCKS.getOrPut(root.absolutePath) { Any() }
    private val rootAad = "org.kysecurity.messages/e2ee-state/v2/$scope".toByteArray()
    private val firstRootAad = "org.kysecurity.messages/e2ee-state/v1/$scope".toByteArray()
    private val random = SecureRandom()

    private var inPlace = InPlace("", emptySet())

    /** There may be files that no root names, from a save or a move that stopped. */
    private var leftovers = true

    fun load(): CryptoSnapshot = synchronized(lock) {
        val sealed = readRoot()
        if (sealed == null) {
            // The root is written first and deleted last, so something else took it away.
            if (partNames().isNotEmpty()) throw CryptoStoreDamagedException("The key store has parts but no root.")
            if (leftovers) sweep(emptySet())
            return snapshotOf(JSONObject(), Generation("", emptyMap(), null, Kept()))
        }
        val (state, generation) = if (isParted(sealed)) openRoot(sealed) else moveOver(sealed)
        for (ref in generation.parts.values + listOfNotNull(generation.lists)) {
            if (partFile(ref.name).length() != ref.length) throw damaged(ref)
        }
        val snapshot = snapshotOf(state, generation)
        inPlace = InPlace(generation.rootDigest, generation.names)
        if (leftovers) sweep(generation.names)
        snapshot
    }

    /**
     * Stores [snapshot] as it is, also if something else was saved since it was read, but not if that
     * replaced room keys [snapshot] left in the store: it doesn't hold those any more.
     */
    fun save(snapshot: CryptoSnapshot): Unit = synchronized(lock) {
        val before = readRoot()
        // Only load() compares what it moved over.
        if (before != null && !isParted(before)) throw IOException("The key store has to be read before it is written.")
        val onDisk = before?.let(::digest).orEmpty()
        val inbound = snapshot.inboundSessions as? RoomKeyMap
        val covers = snapshot.backupCovers as? RoomKeyMap
        val base = generationOf(inbound)?.takeIf { generationOf(covers) === it }
        val present = when {
            before == null -> emptySet()
            inPlace.rootDigest == onDisk -> inPlace.names
            else -> openRoot(before).second.names
        }
        if (base != null && base.parts.values.any { it.name !in present }) {
            throw IOException("The room keys have changed since they were read.")
        }
        val hadLeftovers = leftovers
        leftovers = true
        val kept = base?.kept ?: Kept()
        val written = write(snapshot, base, kept, present, first = before == null)
        commit(written.sealed)
        val saved = Generation(digest(written.sealed), written.parts, written.lists, kept)
        inPlace = InPlace(saved.rootDigest, saved.names)
        if (base == null) {
            // Parts may be there that this state never knew.
            sweep(saved.names)
            return
        }
        inbound?.saved(saved.inbound)
        covers?.saved(saved.covers)
        val replaced = present - saved.names
        for (name in replaced) {
            kept.remove(name)
            files.delete(partFile(name))
        }
        leftovers = hadLeftovers || replaced.any { partFile(it).exists() }
    }

    /** Deletes the store. Throws if a part is still there; the store is then empty, not broken. */
    fun clear(): Unit = synchronized(lock) {
        leftovers = true
        // Without the Keystore key there is nothing to seal with, and nothing to open either.
        if (partNames().isNotEmpty()) runCatching { commit(sealRoot(CryptoSnapshot().stateJson(), emptyMap(), null)) }
        sweep(emptySet())
        if (leftovers) throw IOException("Could not delete the whole key store.")
        files.delete(root)
    }

    /**
     * Writes what [snapshot] changed since [base], or all of it, and seals the root to go with it. [present]
     * are the parts of the root in place; [first]: there is none yet.
     */
    private fun write(
        snapshot: CryptoSnapshot,
        base: Generation?,
        kept: Kept,
        present: Set<String>,
        first: Boolean,
    ): Written {
        val changed = LinkedHashMap<Int, Bucket>()
        if (base != null) {
            val inbound = snapshot.inboundSessions as RoomKeyMap
            val covers = snapshot.backupCovers as RoomKeyMap
            for (bucket in inbound.changedBuckets() + covers.changedBuckets()) {
                changed[bucket] = Bucket(inbound.current(bucket), covers.current(bucket))
            }
        } else {
            val inbound = byBucket(snapshot.inboundSessions)
            val covers = byBucket(snapshot.backupCovers)
            for (bucket in inbound.keys + covers.keys) {
                changed[bucket] = Bucket(inbound[bucket].orEmpty(), covers[bucket].orEmpty())
            }
        }
        val lists = if (snapshot.hasLists) snapshot.listsJson().toString().toByteArray() else null
        val listsContent = lists?.let(::digest).orEmpty()
        val sameLists = base?.lists?.takeIf { it.content == listsContent && it.name in present }
        val newParts = changed.values.any { it.size > 0 } || lists != null && sameLists == null
        // Parts without a root are a store that lost it, so the root comes first.
        if (first && newParts) commit(sealRoot(CryptoSnapshot().stateJson(), emptyMap(), null))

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
            parts[number] = writePart("b$number", content, bucket.inbound.size, bucket.covers.size)
                .also { kept[it.name] = bucket }
        }
        val listsRef = if (lists == null) null else sameLists ?: writePart("lists", lists, content = listsContent)
        // A part has to be there before a root names it.
        if (newParts) files.syncDir(root)
        return Written(sealRoot(snapshot.stateJson(), parts, listsRef), parts, listsRef)
    }

    private fun writePart(kind: String, plain: ByteArray, inbound: Int = 0, covers: Int = 0, content: String = ""): Ref {
        val name = "$kind.${hex(ByteArray(12).also(random::nextBytes))}"
        val sealed = try {
            seal(plain, partAad(name))
        } finally {
            plain.fill(0)
        }
        files.create(partFile(name), sealed)
        return Ref(name, sealed.size.toLong(), digest(sealed), inbound, covers, content)
    }

    private fun sealRoot(state: JSONObject, parts: Map<Int, Ref>, lists: Ref?): ByteArray {
        val named = JSONArray()
        for ((bucket, ref) in parts) named.put(encode(ref).put("bucket", bucket))
        val plain = JSONObject().put("state", state).put("parts", named)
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
        files.move(next, root)
        files.syncDir(root)
    }

    private fun readRoot(): ByteArray? {
        // A `.bak` of an older version is the state before a write that stopped.
        val backup = File("${root.path}.bak")
        if (backup.exists()) files.move(backup, root)
        return if (root.exists()) root.readBytes() else null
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
        val generation = Generation(digest(sealed), parts, json.optJSONObject("lists")?.let(::decode), Kept())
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
        files.create(next, write(old, null, Kept(), emptySet(), first = false).sealed)
        val (state, generation) = openRoot(next.readBytes())
        if (!isSame(old, snapshotOf(state, generation))) throw IOException("The key store could not be moved over.")
        files.move(next, root)
        files.syncDir(root)
        return state to generation
    }

    private fun isSame(old: CryptoSnapshot, new: CryptoSnapshot): Boolean =
        isSame(old.stateJson(), new.stateJson()) &&
            isSame(old.listsJson(), new.listsJson()) &&
            isSame(old.inboundSessions, new.inboundSessions) &&
            isSame(old.backupCovers, new.backupCovers)

    /** Walks [new] once, a bucket at a time. */
    private fun isSame(old: Map<String, InboundRoomSession>, new: Map<String, InboundRoomSession>): Boolean {
        var found = 0
        for ((key, record) in new) {
            if (old[key] != record) return false
            found++
        }
        return found == old.size
    }

    private fun isSame(a: Any?, b: Any?): Boolean = when {
        a is JSONObject && b is JSONObject ->
            a.length() == b.length() && a.keys().asSequence().all { b.has(it) && isSame(a.get(it), b.get(it)) }
        a is JSONArray && b is JSONArray ->
            a.length() == b.length() && (0 until a.length()).all { isSame(a.get(it), b.get(it)) }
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

    private fun partFile(name: String) = File(dir, "$prefix$PART$name")

    private fun partAad(name: String) = "org.kysecurity.messages/e2ee-part/v1/$scope/$name".toByteArray()

    private fun generationOf(map: RoomKeyMap?): Generation? = (map?.stored as? View)?.generation

    private fun byBucket(keys: Map<String, InboundRoomSession>): Map<Int, Map<String, InboundRoomSession>> {
        val buckets = HashMap<Int, LinkedHashMap<String, InboundRoomSession>>()
        for ((key, record) in keys) buckets.getOrPut(bucketFor(key)) { LinkedHashMap() }[key] = record
        return buckets
    }

    private fun encode(ref: Ref) = JSONObject()
        .put("name", ref.name)
        .put("length", ref.length)
        .put("digest", ref.digest)
        .put("inbound", ref.inbound)
        .put("covers", ref.covers)
        .put("content", ref.content)

    private fun decode(json: JSONObject) = Ref(
        name = json.getString("name"),
        length = json.getLong("length"),
        digest = json.getString("digest"),
        inbound = json.getInt("inbound"),
        covers = json.getInt("covers"),
        content = json.getString("content"),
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

        /** One lock per store, whichever instance uses it. */
        private val LOCKS = ConcurrentHashMap<String, Any>()

        private fun named(parts: Map<Int, Ref>, lists: Ref?) =
            (parts.values + listOfNotNull(lists)).mapTo(HashSet()) { it.name }

        private fun isParted(sealed: ByteArray) = sealed.firstOrNull() == PARTED

        private fun bucketFor(key: String): Int = key.hashCode().let { (it xor (it ushr 16)) and (BUCKETS - 1) }

        private fun digest(bytes: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

        private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
    }
}
