package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import java.net.URI
import java.util.function.Predicate

/**
 * Burp's site map tree behind Montoya's add-only `SiteMap`: its host nodes, a walk over every node,
 * and Burp's own remove, which detaches a node and its whole subtree. Node URLs are what Montoya's
 * `SiteMapNode.url()` gives (`https://host/`, `https://host/a`, `https://host/a/b`).
 */
internal class SiteMapInternals(private val api: MontoyaApi, private val internals: BurpInternals) {

    class Node(val ref: Any, val url: String)

    private fun store(): Any {
        val siteMap = internals.unwrap(api.siteMap(), AnchorKey.SITEMAP_TARGET)
        val target =
            internals.read(siteMap, AnchorKey.SITEMAP_TARGET)
                ?: throw InternalsUnavailable("Burp's Target tool is not set up yet", "tool_failed")
        return internals.read(target, AnchorKey.TARGET_STORE)
            ?: throw InternalsUnavailable("Burp's site map store is not set up yet", "tool_failed")
    }

    private fun node(ref: Any): Node =
        Node(ref, internals.call(ref, AnchorKey.SITEMAP_ENTRY_URL).toString())

    /** The host nodes (one per scheme, host and port). */
    fun hosts(): List<Node> =
        (internals.call(store(), AnchorKey.SITEMAP_STORE_HOSTS) as Collection<*>)
            .filterNotNull()
            .map(::node)

    /** Every node of the tree. */
    fun nodes(): List<Node> {
        val seen = ArrayList<Any>()
        internals.call(
            store(),
            AnchorKey.SITEMAP_STORE_WALK,
            Predicate<Any> {
                seen += it
                false
            },
        )
        return seen.map(::node)
    }

    /** Removes [n] and its subtree; false when Burp did not find it. */
    fun remove(n: Node): Boolean =
        internals.call(store(), AnchorKey.SITEMAP_STORE_REMOVE, n.ref) as Boolean

    companion object {
        /** The host of a node URL, lower case; null when it is not a URL. */
        fun hostOf(url: String): String? = runCatching { URI(url).host?.lowercase() }.getOrNull()

        /**
         * The nodes of [nodes] under [prefix] that no other one of them contains: removing these
         * removes all of them. A node contains another when the other's URL continues its own at a
         * path or query boundary, or has the same URL (a host and its root request). [nodes] come
         * parents first (Burp's walk), and the sort keeps that order among equal lengths.
         */
        fun topmost(nodes: List<Node>, prefix: String): List<Node> {
            val under = nodes.filter { it.url.startsWith(prefix) }.sortedBy { it.url.length }
            val kept = ArrayList<Node>()
            for (n in under) {
                if (kept.none { k -> contains(k.url, n.url) }) kept += n
            }
            return kept
        }

        private fun contains(parent: String, child: String): Boolean {
            if (child == parent) return true
            if (!child.startsWith(parent)) return false
            return parent.endsWith("/") ||
                child[parent.length] == '/' ||
                child[parent.length] == '?'
        }
    }
}
