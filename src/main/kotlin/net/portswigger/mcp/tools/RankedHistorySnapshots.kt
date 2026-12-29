package net.portswigger.mcp.tools

import java.util.UUID
import java.util.concurrent.TimeUnit

internal object RankedHistorySnapshots {
    private const val MAX_SNAPSHOTS = 8
    private const val MAX_IDS = 250_000
    private val lifetimeNanos = TimeUnit.MINUTES.toNanos(10)
    private data class Snapshot(val ids: IntArray, val queryHash: String, val createdAt: Long)
    private val snapshots = LinkedHashMap<String, Snapshot>()

    @Synchronized
    fun remember(entries: List<IndexedHttpHistory>, queryHash: String): String {
        require(entries.size <= MAX_IDS) { "Ranked search exceeds $MAX_IDS items; narrow the filters" }
        val now = System.nanoTime()
        removeExpired(now)
        if (snapshots.size >= MAX_SNAPSHOTS) snapshots.remove(snapshots.keys.first())
        val token = UUID.randomUUID().toString()
        snapshots[token] = Snapshot(IntArray(entries.size) { entries[it].id }, queryHash, now)
        return token
    }

    @Synchronized
    fun get(token: String, queryHash: String): IntArray {
        removeExpired(System.nanoTime())
        val snapshot = requireNotNull(snapshots[token]) {
            "Ranked history cursor expired; restart the search without a cursor"
        }
        require(snapshot.queryHash == queryHash) { "Ranked history cursor does not match the current search" }
        return snapshot.ids
    }

    @Synchronized
    fun clear() = snapshots.clear()

    private fun removeExpired(now: Long) {
        snapshots.entries.removeIf { now - it.value.createdAt >= lifetimeNanos }
    }
}

internal fun rankedPageEntries(order: IntArray, live: Map<Int, IndexedHttpHistory>, lastId: Int): Sequence<IndexedHttpHistory> {
    val lastIndex = order.indexOf(lastId)
    require(lastIndex >= 0) { "Ranked history cursor does not match its snapshot" }
    return order.asSequence().drop(lastIndex + 1).mapNotNull(live::get)
}
