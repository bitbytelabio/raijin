package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import java.lang.reflect.Modifier
import java.nio.file.Path
import java.util.function.Supplier

/**
 * Burp's BCheck library behind Montoya's `BChecks` (which can only import): the store that lists
 * and deletes BChecks (deleting also deletes the `.bcheck` file), and the registry that also holds
 * the extension manager ([extensionManager]).
 */
internal class BCheckInternals(private val api: MontoyaApi, private val internals: BurpInternals) {

    /** One BCheck as Burp holds it; [id] is Burp's session id, reassigned at each start. */
    class Entry(
        val ref: Any,
        val id: Int,
        val name: String,
        val file: Path?,
        val script: String,
        val loaded: Boolean,
    )

    /**
     * The scan check registry behind Montoya's BChecks; a lazy holder is resolved through its
     * Supplier.
     */
    private fun registry(): Any {
        val impl = internals.unwrap(api.scanner().bChecks(), AnchorKey.BCHECKS_REGISTRY)
        val reg =
            internals.read(impl, AnchorKey.BCHECKS_REGISTRY)
                ?: throw InternalsUnavailable(
                    "Burp's scan check registry is not set up yet",
                    "tool_failed",
                )
        if (internals.isOwner(reg, AnchorKey.REGISTRY_IMPORTER)) return reg
        val supplier =
            reg.javaClass.declaredFields.singleOrNull {
                !Modifier.isStatic(it.modifiers) && it.type == Supplier::class.java
            } ?: return reg
        return (supplier.apply { isAccessible = true }.get(reg) as Supplier<*>).get() ?: reg
    }

    private fun store(): Any {
        val importer =
            internals.read(registry(), AnchorKey.REGISTRY_IMPORTER)
                ?: throw InternalsUnavailable(
                    "Burp's BCheck importer is not set up yet",
                    "tool_failed",
                )
        return internals.read(importer, AnchorKey.IMPORTER_STORE)
            ?: throw InternalsUnavailable("Burp's BCheck store is not set up yet", "tool_failed")
    }

    /** Burp's extension manager (Extensions > Installed). */
    fun extensionManager(): Any =
        internals.read(registry(), AnchorKey.REGISTRY_EXTENSIONS)
            ?: throw InternalsUnavailable(
                "Burp's extension manager is not set up yet",
                "tool_failed",
            )

    /** Every BCheck in Burp's library (a copy: Burp's list is live). */
    fun list(): List<Entry> {
        val refs = ArrayList(internals.call(store(), AnchorKey.BCHECK_STORE_LIST) as List<*>)
        return refs.filterNotNull().map { b ->
            Entry(
                ref = b,
                id = internals.call(b, AnchorKey.BCHECK_ID) as Int,
                name = internals.call(b, AnchorKey.BCHECK_NAME) as String,
                file = internals.call(b, AnchorKey.BCHECK_FILE) as Path?,
                script = internals.call(b, AnchorKey.BCHECK_SCRIPT) as String? ?: "",
                loaded = internals.call(b, AnchorKey.BCHECK_LOADED) as Boolean,
            )
        }
    }

    /** Deletes [e] from Burp's library and its `.bcheck` file. */
    fun delete(e: Entry) {
        internals.call(store(), AnchorKey.BCHECK_STORE_DELETE, listOf(e.ref))
    }

    companion object {
        /**
         * Whether two BCheck scripts are the same text, line endings and outer blank space aside.
         */
        fun sameScript(a: String, b: String): Boolean =
            a.replace("\r\n", "\n").trim() == b.replace("\r\n", "\n").trim()
    }
}
