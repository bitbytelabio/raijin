package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import java.util.Date

/**
 * Burp's cookie jar itself, behind Montoya's `CookieJar` (which can only add and list): a map of
 * domain -> cookies. Burp locks the map, then a domain's list; so does this. Its own remove looks
 * cookies up by name only, so cookies are removed here by identity.
 */
internal class CookieJarInternals(
    private val api: MontoyaApi,
    private val internals: BurpInternals,
) {

    /** One cookie as Burp holds it; [ref] is Burp's own object. */
    class Entry(
        val ref: Any,
        val name: String,
        val value: String?,
        val domain: String,
        val path: String?,
        val expiry: Date?,
        val secure: Boolean,
        val httpOnly: Boolean,
    )

    @Suppress("UNCHECKED_CAST")
    private fun jar(): MutableMap<String, MutableList<Any>> {
        val impl = internals.unwrap(api.http().cookieJar(), AnchorKey.COOKIEJAR_STORE)
        val store =
            internals.read(impl, AnchorKey.COOKIEJAR_STORE)
                ?: throw InternalsUnavailable("Burp's cookie jar is not set up yet", "tool_failed")
        return internals.read(store, AnchorKey.COOKIEJAR_MAP)
            as MutableMap<String, MutableList<Any>>
    }

    private fun entry(c: Any): Entry =
        Entry(
            ref = c,
            name = internals.call(c, AnchorKey.COOKIE_NAME) as String,
            value = internals.call(c, AnchorKey.COOKIE_VALUE) as String?,
            domain = internals.call(c, AnchorKey.COOKIE_DOMAIN) as String,
            path = internals.call(c, AnchorKey.COOKIE_PATH) as String?,
            expiry = internals.call(c, AnchorKey.COOKIE_EXPIRY) as Date?,
            secure = internals.call(c, AnchorKey.COOKIE_SECURE) as Boolean,
            httpOnly = internals.call(c, AnchorKey.COOKIE_HTTP_ONLY) as Boolean,
        )

    /** Every cookie in the jar. */
    fun entries(): List<Entry> {
        val map = jar()
        val refs = ArrayList<Any>()
        synchronized(map) {
            map.values.forEach { list -> synchronized(list) { refs.addAll(list) } }
        }
        return refs.map(::entry)
    }

    /**
     * Cookies named [name] for [domain] (any case) and [path]; a cookie Burp holds without a path
     * is `/`.
     */
    fun find(name: String, domain: String, path: String): List<Entry> =
        entries().filter {
            it.name == name &&
                it.domain.equals(domain, ignoreCase = true) &&
                (it.path ?: "/") == path
        }

    /** Removes exactly the objects of [targets]; returns how many were removed. */
    fun remove(targets: Collection<Entry>): Int {
        if (targets.isEmpty()) return 0
        val refs = targets.map { it.ref }
        val map = jar()
        var removed = 0
        synchronized(map) {
            map.values.forEach { list ->
                synchronized(list) {
                    val it = list.iterator()
                    while (it.hasNext()) {
                        val c = it.next()
                        if (refs.any { r -> r === c }) {
                            it.remove()
                            removed++
                        }
                    }
                }
            }
        }
        return removed
    }

    /** Empties the jar, or removes the cookies of [domain] (any case); returns how many went. */
    fun clear(domain: String?): Int {
        if (domain != null)
            return remove(entries().filter { it.domain.equals(domain, ignoreCase = true) })
        val map = jar()
        synchronized(map) {
            val count = map.values.sumOf { list -> synchronized(list) { list.size } }
            map.clear()
            return count
        }
    }

    fun setFlags(e: Entry, secure: Boolean, httpOnly: Boolean) {
        internals.call(e.ref, AnchorKey.COOKIE_SET_SECURE, secure)
        internals.call(e.ref, AnchorKey.COOKIE_SET_HTTP_ONLY, httpOnly)
    }
}
