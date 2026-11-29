package io.bitbytelab.raijin.bridge

import java.util.concurrent.ConcurrentLinkedDeque

/**
 * One page read by [TrafficRing.read]: the entries with their seq, how many after the cursor were
 * evicted, the last seq assigned.
 */
data class RingPage<T>(val entries: List<Pair<Long, T>>, val missed: Long, val lastSeq: Long)

/**
 * A bounded ring of items with increasing sequence numbers (from 1), read by cursor. The oldest
 * items are evicted while more than [maxEntries] are held or their [sizeOf] total exceeds
 * [maxBytes]; a reader learns how many it lost through [RingPage.missed].
 *
 * Writers share one lock (seq assignment, insertion and eviction together, like
 * [io.bitbytelab.raijin.events.EventBus]); readers iterate without it.
 */
class TrafficRing<T>(
    private val maxEntries: Int,
    private val maxBytes: Long,
    private val sizeOf: (T) -> Long,
) {
    private class Entry<T>(val seq: Long, val item: T, val size: Long)

    private val buffer = ConcurrentLinkedDeque<Entry<T>>()
    private val lock = Any()
    private var nextSeq = 0L // guarded by lock
    private var count = 0 // guarded by lock
    private var bytes = 0L // guarded by lock

    @Volatile private var lastSeq = 0L

    /** Adds [item] and returns its seq. */
    fun add(item: T): Long {
        val size = sizeOf(item).coerceAtLeast(0)
        synchronized(lock) {
            val seq = ++nextSeq
            buffer.addLast(Entry(seq, item, size))
            count++
            bytes += size
            while (count > maxEntries || bytes > maxBytes) {
                val evicted = buffer.pollFirst() ?: break
                count--
                bytes -= evicted.size
            }
            lastSeq = seq
            return seq
        }
    }

    /** Up to [limit] items with a seq greater than [after], oldest first. */
    fun read(after: Long, limit: Int): RingPage<T> {
        val last = lastSeq
        val entries = ArrayList<Pair<Long, T>>()
        var firstHeld = Long.MAX_VALUE
        for (entry in buffer) {
            if (entry.seq > last) break
            if (firstHeld == Long.MAX_VALUE) firstHeld = entry.seq
            if (entry.seq <= after) continue
            if (entries.size >= limit.coerceAtLeast(0)) break
            entries += entry.seq to entry.item
        }
        // Seqs after the cursor that are no longer held: those before the oldest held one, or all
        // of them when the ring is empty.
        val oldest = if (firstHeld == Long.MAX_VALUE) last + 1 else firstHeld
        val missed = (oldest - 1 - after).coerceAtLeast(0)
        return RingPage(entries, missed, last)
    }
}
