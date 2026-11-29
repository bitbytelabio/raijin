package io.bitbytelab.raijin.bridge.internals

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Where one [AnchorKey] lives in one Burp build: a field of [owner] named [name] whose declared
 * type is [type], or a method of [owner] named [name] with the JVM descriptor [desc].
 */
@Serializable
data class Anchor(
    val owner: String,
    val name: String,
    val type: String? = null,
    val desc: String? = null,
)

/**
 * The name map of one Burp build: every anchor, and the Montoya methods (`name` + JVM descriptor)
 * of the interfaces Raijin goes around, so that the next build's scan can say when Montoya gains an
 * API for one of them.
 */
@Serializable
data class InternalsMap(
    val version: String,
    val build: Long,
    val anchors: Map<String, Anchor>,
    val montoya: Map<String, List<String>> = emptyMap(),
)

/** One shipped map: Burp [version], Montoya `buildNumber()` [build], resource [file]. */
@Serializable
data class IndexEntry(val version: String, val build: Long, val file: String) {
    /** `2026.11.3 (20261103000055239)`. */
    fun label(): String = "$version ($build)"
}

@Serializable data class InternalsIndex(val maps: List<IndexEntry>)

/** The name maps shipped in `src/main/resources/burp-internals/`, one per supported Burp build. */
object InternalsMaps {
    const val RESOURCE_DIR = "burp-internals"

    val json = Json {
        prettyPrint = true
        prettyPrintIndent = "  "
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    private val index: List<IndexEntry> by lazy {
        val text = resource("index.json") ?: return@lazy emptyList()
        json.decodeFromString(InternalsIndex.serializer(), text).maps.sortedBy { it.build }
    }

    private val loaded = java.util.concurrent.ConcurrentHashMap<Long, InternalsMap>()

    /** Every shipped map, by build. */
    fun index(): List<IndexEntry> = index

    /** The map for [build], or null when Raijin ships none for it. */
    fun load(build: Long): InternalsMap? {
        loaded[build]?.let {
            return it
        }
        val entry = index.firstOrNull { it.build == build } ?: return null
        val text = resource(entry.file) ?: return null
        val map = json.decodeFromString(InternalsMap.serializer(), text)
        return loaded.putIfAbsent(build, map) ?: map
    }

    private fun resource(name: String): String? =
        InternalsMaps::class.java.getResourceAsStream("/$RESOURCE_DIR/$name")?.use {
            it.readBytes().toString(Charsets.UTF_8)
        }
}
