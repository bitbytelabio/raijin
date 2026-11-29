package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi

/**
 * Burp's Repeater tabs behind Montoya's send-only `Repeater`: the tab list in tab order, each tab's
 * title and current request. Read only: Burp has no single call that renames a tab's label or
 * closes a tab (docs/dev/burp-internals.md).
 */
internal class RepeaterInternals(
    private val api: MontoyaApi,
    private val internals: BurpInternals,
) {

    class Tab(val ref: Any, val title: String?)

    private fun tabList(): List<*> {
        val repeater = internals.unwrap(api.repeater(), AnchorKey.REPEATER_TOOL)
        val tool = internals.read(repeater, AnchorKey.REPEATER_TOOL) ?: unavailable("tool")
        val ui = internals.read(tool, AnchorKey.REPEATER_TOOL_UI) ?: unavailable("UI")
        val manager =
            internals.read(ui, AnchorKey.REPEATER_UI_MANAGER)
                ?: unavailable("tabs (open the Repeater tab once)")
        return internals.read(manager, AnchorKey.REPEATER_MANAGER_TABS) as List<*>?
            ?: unavailable("tab list")
    }

    private fun unavailable(what: String): Nothing =
        throw InternalsUnavailable("Burp's Repeater $what is not set up yet", "tool_failed")

    /** The tabs in tab order. */
    fun tabs(): List<Tab> {
        val list = tabList()
        val copy = synchronized(list) { ArrayList(list) }
        return copy.filterNotNull().map {
            Tab(it, internals.call(it, AnchorKey.REPEATER_TAB_TITLE) as String?)
        }
    }

    /** The request in [tab]'s editor, or null for a tab kind without one. */
    fun request(tab: Tab): ByteArray? {
        if (!internals.isOwner(tab.ref, AnchorKey.REPEATER_TAB_REQUEST)) return null
        val message = internals.call(tab.ref, AnchorKey.REPEATER_TAB_REQUEST) ?: return null
        val holder = internals.call(message, AnchorKey.MESSAGE_BYTES) ?: return null
        return internals.call(holder, AnchorKey.BYTES_ARRAY) as ByteArray?
    }
}
