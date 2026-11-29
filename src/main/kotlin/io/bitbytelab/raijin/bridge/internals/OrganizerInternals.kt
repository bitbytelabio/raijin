package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Burp's Organizer behind Montoya's `Organizer` (send and read only): its items by id, and the
 * Organizer table model that sets their status and removes them, as the Organizer's own menu does
 * (the model updates the table and the project).
 */
internal class OrganizerInternals(
    private val api: MontoyaApi,
    private val internals: BurpInternals,
) {

    private fun store(): Any {
        val organizer = internals.unwrap(api.organizer(), AnchorKey.ORGANIZER_STORE)
        return internals.read(organizer, AnchorKey.ORGANIZER_STORE)
            ?: throw InternalsUnavailable("Burp's Organizer is not set up yet", "tool_failed")
    }

    private fun model(): Any =
        internals.read(store(), AnchorKey.ORGANIZER_MODEL)
            ?: throw InternalsUnavailable("Burp's Organizer table is not set up yet", "tool_failed")

    /** Burp's items with Montoya ids [ids], by id. */
    fun items(ids: Collection<Int>): Map<Int, Any> =
        (internals.call(store(), AnchorKey.ORGANIZER_STORE_LIST) as List<*>)
            .filterNotNull()
            .associateBy { internals.call(it, AnchorKey.ORGANIZER_ITEM_ID) as Int }
            .filterKeys { it in ids }

    /** Sets [items] to the status named [status] (a constant of Burp's status enum). */
    fun setStatus(items: List<Any>, status: String) {
        val enumType = internals.method(AnchorKey.ORGANIZER_MODEL_SET_STATUS).parameterTypes[1]
        val value =
            enumType.enumConstants?.firstOrNull { (it as Enum<*>).name == status }
                ?: throw InternalsUnavailable(
                    "Burp's Organizer has no status $status",
                    "tool_failed",
                )
        internals.call(model(), AnchorKey.ORGANIZER_MODEL_SET_STATUS, ArrayList(items), value)
    }

    /** Removes [items] from the Organizer and the project; waits for Burp to finish. */
    fun remove(items: List<Any>) {
        val done =
            internals.call(model(), AnchorKey.ORGANIZER_MODEL_REMOVE, ArrayList(items))
                as CompletableFuture<*>
        done.get(30, TimeUnit.SECONDS)
    }
}
