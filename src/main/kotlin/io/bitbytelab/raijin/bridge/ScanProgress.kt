package io.bitbytelab.raijin.bridge

/**
 * Whether a scan task has ended. Montoya reports no end state: an audit's statusMessage() may say
 * so ([AuditAuthRules.isTerminalStatus]), a crawl's is not implemented (on Burp builds with a name
 * map, [io.bitbytelab.raijin.bridge.internals.BurpInternals] reads the crawl's task state instead),
 * and an audit started through the API stays open. So a task whose counters (requests, errors,
 * issues, new site map entries) have not moved for [IDLE_LIMIT_MS] between two status reads counts
 * as ended too, unless Burp says it is paused or waiting.
 */
internal class ScanProgress(private val now: () -> Long = System::currentTimeMillis) {
    private var counters: List<Int?>? = null
    private var changedAt = 0L

    /** Records [current]; how long, in ms, the counters have stayed as they are. */
    @Synchronized
    fun idleMs(current: List<Int?>): Long {
        val t = now()
        if (current != counters) {
            counters = current
            changedAt = t
        }
        return t - changedAt
    }

    companion object {
        const val IDLE_LIMIT_MS = 120_000L

        /**
         * `ended_by` for a task with [status] whose counters have been still for [idleMs], and
         * whose Burp task state says [taskEnded] (Burp internals, null when unknown); null while it
         * runs.
         */
        fun endedBy(status: String?, idleMs: Long, taskEnded: Boolean? = null): String? {
            val s = status?.trim().orEmpty()
            if (s.isNotEmpty() && AuditAuthRules.isTerminalStatus(s)) return "status"
            if (taskEnded == true) return "task_state"
            val lower = s.lowercase()
            if ("paused" in lower || "waiting" in lower) return null
            return if (idleMs >= IDLE_LIMIT_MS) "idle" else null
        }
    }
}
