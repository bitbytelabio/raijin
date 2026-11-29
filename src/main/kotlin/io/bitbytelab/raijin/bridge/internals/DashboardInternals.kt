package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * Burp's Dashboard tasks behind Montoya's Scanner: every task (also those started in the UI) with
 * its id, type and state, and pause, resume, cancel and delete as the Dashboard does them.
 */
internal class DashboardInternals(
    private val api: MontoyaApi,
    private val internals: BurpInternals,
) {

    class Task(
        val ref: Any,
        val id: Int,
        val type: String?,
        val name: String?,
        val ended: Boolean,
        val paused: Boolean,
        val cancelled: Boolean,
    ) {
        /** `ended` is true for a cancelled task too, so cancelled is checked first. */
        val state: String
            get() =
                when {
                    cancelled -> "cancelled"
                    ended -> "finished"
                    paused -> "paused"
                    else -> "running"
                }

        fun json(): JsonObject = buildJsonObject {
            put("task_id", "burp-$id")
            put("burp_task_id", id)
            put("type", type)
            put("name", name)
            put("state", state)
        }
    }

    private fun dashboard(): Any {
        val scanner = internals.unwrap(api.scanner(), AnchorKey.SCANNER_DASHBOARD)
        return internals.read(scanner, AnchorKey.SCANNER_DASHBOARD)
            ?: throw InternalsUnavailable("Burp's Dashboard is not set up yet", "tool_failed")
    }

    private fun engine(): Any =
        internals.read(dashboard(), AnchorKey.DASHBOARD_ENGINE)
            ?: throw InternalsUnavailable("Burp's task engine is not set up yet", "tool_failed")

    private fun task(t: Any): Task =
        Task(
            ref = t,
            id = internals.call(t, AnchorKey.TASK_ID) as Int,
            type =
                internals.call(t, AnchorKey.TASK_TYPE)?.let {
                    (internals.call(it, AnchorKey.TASK_TYPE_ID) as String?)?.lowercase()
                },
            name = internals.call(t, AnchorKey.TASK_CAPTION) as String?,
            ended = internals.call(t, AnchorKey.TASK_ENDED) as Boolean,
            paused = internals.call(t, AnchorKey.TASK_PAUSED) as Boolean,
            cancelled = internals.call(t, AnchorKey.TASK_CANCELLED) as Boolean,
        )

    /** Every Dashboard task. */
    fun tasks(): List<Task> =
        ArrayList(internals.call(engine(), AnchorKey.ENGINE_TASKS) as List<*>)
            .filterNotNull()
            .map(::task)

    fun task(id: Int): Task? = tasks().firstOrNull { it.id == id }

    /** The Dashboard id of Montoya's [crawl]. */
    fun crawlTaskId(crawl: Any): Int? =
        internals.read(internals.unwrap(crawl, AnchorKey.CRAWL_TASK), AnchorKey.CRAWL_TASK)?.let {
            internals.call(it, AnchorKey.TASK_ID) as Int
        }

    fun pause(t: Task) {
        internals.call(t.ref, AnchorKey.TASK_PAUSE)
    }

    fun resume(t: Task) {
        internals.call(t.ref, AnchorKey.TASK_RESUME)
    }

    /** Cancels [t] as the Dashboard does: the task stays listed, cancelled. */
    fun cancel(t: Task) {
        internals.call(t.ref, AnchorKey.TASK_CANCEL)
    }

    /** Deletes Dashboard task [id] the way Montoya's `ScanTask.delete()` does. */
    fun delete(id: Int) {
        val panel =
            internals.call(dashboard(), AnchorKey.DASHBOARD_PANEL)
                ?: throw InternalsUnavailable(
                    "Burp's Dashboard panel is not set up yet",
                    "tool_failed",
                )
        internals.call(panel, AnchorKey.PANEL_DELETE_TASK, id)
    }
}
