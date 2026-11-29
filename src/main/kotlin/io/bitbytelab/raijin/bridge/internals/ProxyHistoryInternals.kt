package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi

/**
 * Burp's Proxy HTTP history list behind Montoya's read-only `Proxy.history()`: an observable list
 * of rows that Burp's own Delete and Clear history work on (`removeAll`, `clear`).
 */
internal class ProxyHistoryInternals(
    private val api: MontoyaApi,
    private val internals: BurpInternals,
) {

    @Suppress("UNCHECKED_CAST")
    private fun historyList(): MutableList<Any> {
        val proxy = internals.unwrap(api.proxy(), AnchorKey.PROXY_HISTORY_SOURCE)
        val source =
            internals.read(proxy, AnchorKey.PROXY_HISTORY_SOURCE) ?: unavailable("history source")
        val tool =
            internals.read(source, AnchorKey.HISTORY_SOURCE_TOOL) ?: unavailable("Proxy tool")
        val model =
            internals.call(tool, AnchorKey.PROXY_TOOL_HISTORY_MODEL) ?: unavailable("history model")
        return internals.call(model, AnchorKey.HISTORY_MODEL_LIST) as MutableList<Any>?
            ?: unavailable("history list")
    }

    private fun unavailable(what: String): Nothing =
        throw InternalsUnavailable("Burp's Proxy $what is not set up yet", "tool_failed")

    /** Deletes the history items with Montoya ids [ids]; returns the ids it deleted. */
    fun delete(ids: Set<Int>): Set<Int> {
        val rows = LinkedHashMap<Int, Any>()
        api.proxy()
            .history { it.id() in ids }
            .forEach { item ->
                val entry =
                    internals.read(
                        internals.unwrap(item, AnchorKey.HISTORY_ITEM_ENTRY),
                        AnchorKey.HISTORY_ITEM_ENTRY,
                    )
                val row = entry?.let { internals.read(it, AnchorKey.HISTORY_ENTRY_ROW) }
                if (row != null) rows[item.id()] = row
            }
        if (rows.isEmpty()) return emptySet()
        // One removeAll, as Burp's own Delete item does: one change event for the table.
        historyList().removeAll(rows.values.toList())
        return rows.keys
    }

    /** Empties the history; returns how many items it held. */
    fun clear(): Int {
        val list = historyList()
        val count = list.size
        list.clear()
        return count
    }
}
