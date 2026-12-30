package org.kysecurity.messages.core.crypto

/** The stored room keys of one [CryptoSnapshot], in [size] buckets that are read one at a time. */
internal interface RoomKeyBuckets {
    val size: Int

    fun bucketOf(key: String): Int

    /** The keys of [bucket]. Throws if it can't be read whole: that is never "no keys". */
    fun read(bucket: Int): Map<String, InboundRoomSession>

    /** Whether [bucket] certainly holds nothing, without reading it. */
    fun isEmpty(bucket: Int): Boolean

    /** Whether [bucket] has a key that is [InboundRoomSession.onlyHere], if possible without reading it. */
    fun hasKeysOnlyHere(bucket: Int): Boolean
}

/**
 * Room keys that stay in the store until they are asked for. What was put here or removed is kept in
 * [changes] until the snapshot is saved, so a save knows which buckets to write again.
 */
internal class RoomKeyMap(stored: RoomKeyBuckets) : AbstractMutableMap<String, InboundRoomSession>() {
    var stored = stored
        private set

    /** By bucket, the new value of each key that differs from the store; null for one that was removed. */
    private val changes = HashMap<Int, LinkedHashMap<String, InboundRoomSession?>>()

    fun changedBuckets(): Set<Int> = changes.keys.toSet()

    /** The keys of [bucket] as they are now. */
    fun current(bucket: Int): Map<String, InboundRoomSession> {
        val mine = changes[bucket] ?: return stored.read(bucket)
        val merged = LinkedHashMap(stored.read(bucket))
        for ((key, record) in mine) if (record == null) merged.remove(key) else merged[key] = record
        return merged
    }

    /** Asked at every load and save, so it reads no more than the changed buckets that need it. */
    val hasKeysOnlyHere: Boolean
        get() = changes.values.any { mine -> mine.values.any { it?.onlyHere == true } } ||
            (0 until stored.size).any { bucket ->
                stored.hasKeysOnlyHere(bucket) && (bucket !in changes || current(bucket).values.any { it.onlyHere })
            }

    /** [items] in the order of the buckets their keys belong to, so going through them reads each bucket once. */
    fun <T> byBucket(items: List<T>, key: (T) -> String): List<T> =
        items.map { stored.bucketOf(key(it)) to it }.sortedBy { it.first }.map { it.second }

    /** After a save: [now] holds what this map holds. */
    fun saved(now: RoomKeyBuckets) {
        stored = now
        changes.clear()
    }

    /** Something else was saved: [now] is what the changes in this map differ from. */
    fun follow(now: RoomKeyBuckets) {
        val mine = changes.values.flatMap { it.entries }
        stored = now
        changes.clear()
        // The buckets may be other ones now.
        for ((key, record) in mine) change(key, record)
    }

    override fun get(key: String): InboundRoomSession? {
        val bucket = stored.bucketOf(key)
        changes[bucket]?.let { if (key in it) return it[key] }
        return if (stored.isEmpty(bucket)) null else stored.read(bucket)[key]
    }

    override fun containsKey(key: String): Boolean = get(key) != null

    override fun put(key: String, value: InboundRoomSession): InboundRoomSession? {
        val old = get(key)
        if (old != value) change(key, value)
        return old
    }

    override fun remove(key: String): InboundRoomSession? {
        val old = get(key)
        if (old != null) change(key, null)
        return old
    }

    private fun change(key: String, value: InboundRoomSession?) {
        changes.getOrPut(stored.bucketOf(key)) { LinkedHashMap() }[key] = value
    }

    override fun isEmpty(): Boolean = !entries.iterator().hasNext()

    override val entries: MutableSet<MutableMap.MutableEntry<String, InboundRoomSession>> =
        object : AbstractMutableSet<MutableMap.MutableEntry<String, InboundRoomSession>>() {
            override val size: Int get() = iterator().asSequence().count()

            override fun add(element: MutableMap.MutableEntry<String, InboundRoomSession>) = throw UnsupportedOperationException()

            override fun iterator() = Entries()
        }

    /** Holds one bucket at a time. */
    private inner class Entries : MutableIterator<MutableMap.MutableEntry<String, InboundRoomSession>> {
        private val touched = changedBuckets()
        private var bucket = 0
        private var inBucket: Iterator<Map.Entry<String, InboundRoomSession>> = emptyMap<String, InboundRoomSession>().iterator()
        private var last: String? = null

        override fun hasNext(): Boolean {
            while (!inBucket.hasNext() && bucket < stored.size) {
                val next = bucket++
                if (next in touched || !stored.isEmpty(next)) inBucket = current(next).entries.iterator()
            }
            return inBucket.hasNext()
        }

        override fun next(): MutableMap.MutableEntry<String, InboundRoomSession> {
            if (!hasNext()) throw NoSuchElementException()
            val entry = inBucket.next()
            last = entry.key
            return object : MutableMap.MutableEntry<String, InboundRoomSession> {
                override val key = entry.key
                override var value = entry.value
                    private set

                override fun setValue(newValue: InboundRoomSession): InboundRoomSession =
                    value.also { put(key, newValue); value = newValue }

                override fun equals(other: Any?) = other is Map.Entry<*, *> && other.key == key && other.value == value

                override fun hashCode() = key.hashCode() xor value.hashCode()
            }
        }

        override fun remove() {
            change(checkNotNull(last), null)
            last = null
        }
    }
}
