package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import javax.swing.SwingUtilities

/**
 * Burp's Bambda library behind Montoya's import-only `Bambda`. The library's entries keep their
 * real accessor names (`id()`, `name()`, `function()`, `location()`). Its list is a JavaFX list
 * feeding a Swing table, so changes run on the Swing event thread.
 */
internal class BambdaInternals(private val api: MontoyaApi, private val internals: BurpInternals) {

    class Entry(
        val ref: Any,
        val id: String,
        val name: String,
        val function: String?,
        val location: String?,
    )

    private fun store(): Any {
        val impl = internals.unwrap(api.bambda(), AnchorKey.BAMBDA_STORE)
        return internals.read(impl, AnchorKey.BAMBDA_STORE)
            ?: throw InternalsUnavailable("Burp's Bambda library is not set up yet", "tool_failed")
    }

    /** Every Bambda in Burp's library (built-in templates are not in it). */
    fun list(): List<Entry> {
        val refs = onEdt {
            ArrayList(internals.call(store(), AnchorKey.BAMBDA_STORE_LIST) as List<*>)
        }
        return refs.filterNotNull().map { b ->
            Entry(
                ref = b,
                id = accessor(b, "id") as String,
                name = accessor(b, "name") as String? ?: "",
                function = (accessor(b, "function") as Enum<*>?)?.name,
                location = (accessor(b, "location") as Enum<*>?)?.name,
            )
        }
    }

    /** Deletes [e] from Burp's library and its file. */
    fun delete(e: Entry) {
        onEdt { internals.call(store(), AnchorKey.BAMBDA_STORE_DELETE, e.ref) }
    }

    private fun accessor(o: Any, name: String): Any? =
        o.javaClass.methods
            .first { it.name == name && it.parameterCount == 0 }
            .apply { isAccessible = true }
            .invoke(o)

    private fun <T> onEdt(block: () -> T): T {
        if (SwingUtilities.isEventDispatchThread()) return block()
        var result: Result<T>? = null
        SwingUtilities.invokeAndWait { result = runCatching(block) }
        return result!!.getOrThrow()
    }
}
