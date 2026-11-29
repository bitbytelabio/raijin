package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity
import java.util.function.Predicate

/**
 * Burp's scan issue store behind Montoya's read-only issues: each issue's serial number (its id in
 * Burp), and delete, severity and confidence changes as Burp's own issue actions make them (change
 * the issue, then tell the store it was updated).
 */
internal class IssueInternals(private val api: MontoyaApi, private val internals: BurpInternals) {

    private fun store(): Any {
        val siteMap = internals.unwrap(api.siteMap(), AnchorKey.SITEMAP_ISSUES)
        return internals.read(siteMap, AnchorKey.SITEMAP_ISSUES)
            ?: throw InternalsUnavailable("Burp's issue store is not set up yet", "tool_failed")
    }

    /**
     * Burp's serial number of Montoya's [issue], or null when it has none (an issue not in Burp).
     */
    fun serialOf(issue: AuditIssue): Long? =
        internals
            .guard {
                val inner =
                    internals.read(
                        internals.unwrap(issue, AnchorKey.ISSUE_INNER),
                        AnchorKey.ISSUE_INNER,
                    )
                inner?.let { internals.call(it, AnchorKey.ISSUE_SERIAL) as Long }
            }
            .getOrNull()

    /** Burp's issue with [serial], or null. */
    fun bySerial(serial: Long): Any? {
        val all = internals.call(store(), AnchorKey.ISSUES_LIST, Predicate<Any> { true }) as List<*>
        return all.firstOrNull {
            it != null && internals.call(it, AnchorKey.ISSUE_SERIAL) == serial
        }
    }

    /** Montoya's view of the issue with [serial] (for its name), or null. */
    fun montoyaIssue(serial: Long): AuditIssue? =
        api.siteMap().issues().firstOrNull { serialOf(it) == serial }

    fun delete(issue: Any) {
        internals.call(store(), AnchorKey.ISSUES_DELETE, listOf(issue))
    }

    fun setSeverity(issue: Any, severity: AuditIssueSeverity) {
        val code =
            severityCodes[severity]
                ?: throw InternalsUnavailable(
                    "Burp has no code for severity $severity",
                    "tool_failed",
                )
        internals.call(issue, AnchorKey.ISSUE_SET_SEVERITY, code)
        internals.call(store(), AnchorKey.ISSUES_UPDATED, listOf(issue))
    }

    fun setConfidence(issue: Any, confidence: AuditIssueConfidence) {
        val code =
            confidenceCodes[confidence]
                ?: throw InternalsUnavailable(
                    "Burp has no code for confidence $confidence",
                    "tool_failed",
                )
        internals.call(issue, AnchorKey.ISSUE_SET_CONFIDENCE, code)
        internals.call(store(), AnchorKey.ISSUES_UPDATED, listOf(issue))
    }

    fun severity(issue: Any): AuditIssueSeverity? =
        internals.call(
            null,
            AnchorKey.ISSUE_SEVERITY_OF,
            internals.call(issue, AnchorKey.ISSUE_SEVERITY),
        ) as AuditIssueSeverity?

    fun confidence(issue: Any): AuditIssueConfidence? =
        internals.call(
            null,
            AnchorKey.ISSUE_CONFIDENCE_OF,
            internals.call(issue, AnchorKey.ISSUE_CONFIDENCE),
        ) as AuditIssueConfidence?

    /** Montoya severity -> Burp's byte code, from Burp's own converter (codes -1..4). */
    private val severityCodes: Map<AuditIssueSeverity, Byte>
        get() = codes(-1..4, AnchorKey.ISSUE_SEVERITY_OF)

    /** Montoya confidence -> Burp's byte code (codes 1..4). */
    private val confidenceCodes: Map<AuditIssueConfidence, Byte>
        get() = codes(1..4, AnchorKey.ISSUE_CONFIDENCE_OF)

    /** Converter [key] applied to each code in [range]; a code it rejects is left out. */
    @Suppress("UNCHECKED_CAST")
    private fun <E> codes(range: IntRange, key: AnchorKey): Map<E, Byte> {
        internals.method(key) // a missing converter is InternalsUnavailable, not an empty map
        return range
            .mapNotNull { c ->
                runCatching { internals.call(null, key, c.toByte()) as E? }
                    .getOrNull()
                    ?.let { it to c.toByte() }
            }
            .toMap()
    }
}
