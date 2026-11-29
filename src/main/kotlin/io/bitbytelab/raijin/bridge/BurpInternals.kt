package io.bitbytelab.raijin.bridge

import java.lang.reflect.Proxy

/**
 * What Montoya leaves out, read from Burp's own objects. A crawl's `statusMessage()` throws (Burp
 * 2026.11.3), so whether a crawl has ended comes from Burp's task object behind it.
 *
 * Burp's classes are obfuscated and their names change with every build, so the names below are
 * pinned to one build, [BUILD]. On any other build, or when a name is missing, every read returns
 * null and callers fall back to the idle heuristic in [ScanProgress]. Updating them for a new Burp:
 * docs/dev/burp-internals.md.
 */
internal object BurpInternals {
    /** The Burp release the names are taken from. */
    const val VERSION = "2026.11.3"

    /** Montoya's `Version.buildNumber()` of that release. */
    const val BUILD = 20261103000055239L

    /**
     * Montoya's Crawl is a `java.lang.reflect.Proxy`; its handler (`burp.Zo7d`) holds `burp.Z_5`
     * here.
     */
    private const val PROXY_TARGET = "ZX"

    /** `burp.Z_5`'s field holding the scanner task, a `burp.Zru` (`burp.Zpo_`). */
    private const val CRAWL_TASK = "Zs"

    /** `burp.Zru` method: true once the task has finished or been stopped. */
    private const val TASK_ENDED = "ZL"

    /**
     * Whether [crawl] has ended, by Burp's own task state; null when [build] is not [BUILD] or the
     * state cannot be read.
     */
    fun crawlEnded(crawl: Any, build: Long?): Boolean? {
        if (build != BUILD) return null
        return try {
            val impl =
                if (Proxy.isProxyClass(crawl.javaClass)) {
                    field(Proxy.getInvocationHandler(crawl), PROXY_TARGET)
                } else {
                    crawl
                } ?: return null
            val task = field(impl, CRAWL_TASK) ?: return null
            task.javaClass.getMethod(TASK_ENDED).apply { isAccessible = true }.invoke(task)
                as? Boolean
        } catch (_: Throwable) {
            null
        }
    }

    private fun field(owner: Any, name: String): Any? =
        owner.javaClass.getDeclaredField(name).apply { isAccessible = true }.get(owner)
}
