package io.bitbytelab.raijin.bridge

import io.bitbytelab.raijin.core.BodyText
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.put

/**
 * Output shaping shared by the proxy and Autorize tools: caller-supplied limits brought into the
 * range a tool supports, and raw HTTP messages made safe for a JSON result.
 */
internal object ProxyLimits {

    /**
     * [value] within [min]..[max]. An out-of-range value is served at the nearest bound and
     * recorded in [clamped] under [name] (the result's `<name>_clamped_to`, see [putClamped])
     * instead of failing the call.
     */
    fun clamp(name: String, value: Int, min: Int, max: Int, clamped: MutableMap<String, Int>): Int {
        val result = value.coerceIn(min, max)
        if (result != value) clamped[name] = result
        return result
    }

    /**
     * Puts each entry of [clamped] as `<name>_clamped_to`: the value a clamped parameter was served
     * at.
     */
    fun JsonObjectBuilder.putClamped(clamped: Map<String, Int>) = clamped.forEach { (k, v) ->
        put("${k}_clamped_to", v)
    }

    /**
     * A raw HTTP message for a tool result: the head (request or status line and headers) as it is,
     * the body through [BodyText], so a binary body becomes a placeholder and a long one is cut at
     * [maxLength] characters without losing the head. A [maxLength] of null or below 1 uses
     * [BodyText.DEFAULT_MAX_LENGTH].
     */
    fun renderMessage(raw: String, maxLength: Int?, label: String): BodyText.Rendered {
        val boundary = raw.indexOf("\r\n\r\n")
        if (boundary < 0) return BodyText.render(raw, maxLength, label = label)
        val head = BodyText.stripLoneSurrogates(raw.substring(0, boundary + 4))
        val body = BodyText.render(raw.substring(boundary + 4), maxLength, label = "$label body")
        return BodyText.Rendered(head + body.text, body.binary, body.truncated, raw.length)
    }
}
