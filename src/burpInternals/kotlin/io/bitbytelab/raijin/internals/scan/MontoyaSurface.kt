package io.bitbytelab.raijin.internals.scan

import io.bitbytelab.raijin.internals.scan.JarIndex.Companion.dotted

/**
 * The Montoya interfaces Raijin goes around with Burp internals. A method added to one of them in a
 * new Burp may be the API that makes an anchor unnecessary, so each scan lists their methods and
 * the diff shows what changed.
 */
object MontoyaSurface {
    val INTERFACES =
        listOf(
            "burp/api/montoya/http/sessions/CookieJar",
            "burp/api/montoya/http/message/Cookie",
            "burp/api/montoya/scanner/bchecks/BChecks",
            "burp/api/montoya/bambda/Bambda",
            "burp/api/montoya/scanner/Scanner",
            "burp/api/montoya/scanner/ScanTask",
            "burp/api/montoya/scanner/Crawl",
            "burp/api/montoya/scanner/audit/Audit",
            "burp/api/montoya/scanner/audit/issues/AuditIssue",
            "burp/api/montoya/sitemap/SiteMap",
            "burp/api/montoya/proxy/Proxy",
            "burp/api/montoya/proxy/ProxyHttpRequestResponse",
            "burp/api/montoya/repeater/Repeater",
            "burp/api/montoya/intruder/Intruder",
            "burp/api/montoya/organizer/Organizer",
            "burp/api/montoya/organizer/OrganizerItem",
            "burp/api/montoya/extension/Extension",
        )

    /** Interface FQN -> its declared methods as sorted `name + JVM descriptor`. */
    fun of(ix: JarIndex): Map<String, List<String>> = INTERFACES.associate { name ->
        dotted(name) to
            ix.cls(name)
                ?.methods
                .orEmpty()
                .filter { it.name != "<clinit>" }
                .map { it.name + it.desc }
                .sorted()
    }
}
