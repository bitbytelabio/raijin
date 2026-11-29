package io.bitbytelab.raijin.internals.scan

import io.bitbytelab.raijin.bridge.internals.Anchor
import io.bitbytelab.raijin.bridge.internals.AnchorKey
import io.bitbytelab.raijin.bridge.internals.IndexEntry
import io.bitbytelab.raijin.bridge.internals.InternalsIndex
import io.bitbytelab.raijin.bridge.internals.InternalsMap
import io.bitbytelab.raijin.bridge.internals.InternalsMaps
import java.io.File
import kotlin.system.exitProcess

/**
 * `./gradlew burpInternalsScan`: finds every [AnchorKey] in a `burpsuite.jar`, prints how it
 * compares with the map of the closest older build, and writes the new build's map when every
 * anchor was found. `--check` compares with the build's existing map instead and writes nothing.
 */
fun main(args: Array<String>) {
    val opts = args.toList().windowed(2, 1, partialWindows = true)
    fun opt(name: String): String? = opts.firstOrNull { it[0] == name }?.getOrNull(1)
    val jar = File(opt("--jar") ?: usage("--jar is required"))
    val maps = File(opt("--maps") ?: usage("--maps is required"))
    val report = File(opt("--report") ?: usage("--report is required"))
    val check = "--check" in args
    if (!jar.isFile) usage("no Burp jar at $jar (pass -PburpJar=<path>)")

    val started = System.nanoTime()
    val ix = JarIndex(jar)
    val burp =
        opt("--build")?.let { b ->
            BurpBuild(opt("--version") ?: usage("--build needs --version"), b.toLong())
        }
            ?: BurpBuild.read(jar, ix)
            ?: usage(
                "cannot read Burp's build from the jar: pass -PburpBuild=<buildNumber> -PburpVersion=<x.y.z>",
            )
    println(
        "Burp ${burp.version} (${burp.build}): ${ix.classes.size} classes indexed in ${(System.nanoTime() - started) / 1_000_000} ms",
    )

    val outcomes = Fingerprints(ix).resolveAll()
    val surface = MontoyaSurface.of(ix)
    val index = readIndex(maps)

    if (check) exitProcess(check(maps, burp, outcomes, surface))

    val base =
        (index.filter { it.build < burp.build }.maxByOrNull { it.build }
                ?: index.maxByOrNull { it.build })
            ?.let { e -> readMap(File(maps, e.file)) }
    val text = diff(burp, base, outcomes, surface)
    println(text)
    report.mkdirs()
    File(report, "${burp.build}-diff.md").writeText(text)

    val found = outcomes.mapValues { (it.value as? Outcome.Found)?.anchor }
    val map =
        InternalsMap(
            burp.version,
            burp.build,
            LinkedHashMap<String, Anchor>().apply {
                found.forEach { (k, a) -> if (a != null) put(k.key, a) }
            },
            surface,
        )
    val json = InternalsMaps.json.encodeToString(InternalsMap.serializer(), map) + "\n"
    if (found.values.any { it == null }) {
        val partial = File(report, "${burp.build}.partial.json")
        partial.writeText(json)
        println("Not every anchor was found: wrote $partial, left $maps untouched.")
        exitProcess(1)
    }
    val file = "${burp.build}.json"
    File(maps, file).writeText(json)
    val entries =
        (index.filter { it.build != burp.build } + IndexEntry(burp.version, burp.build, file))
            .sortedBy { it.build }
    File(maps, "index.json")
        .writeText(
            InternalsMaps.json.encodeToString(
                InternalsIndex.serializer(),
                InternalsIndex(entries),
            ) + "\n",
        )
    println("Wrote ${File(maps, file)} and index.json.")
}

private fun usage(message: String): Nothing {
    System.err.println("burpInternalsScan: $message")
    exitProcess(2)
}

private fun readIndex(maps: File): List<IndexEntry> {
    val f = File(maps, "index.json")
    if (!f.isFile) return emptyList()
    return InternalsMaps.json.decodeFromString(InternalsIndex.serializer(), f.readText()).maps
}

private fun readMap(f: File): InternalsMap? =
    if (f.isFile) InternalsMaps.json.decodeFromString(InternalsMap.serializer(), f.readText())
    else null

/** `owner#name : type` for a field, `owner#name desc` for a method. */
private fun show(a: Anchor?): String =
    when {
        a == null -> ""
        a.type != null -> "${a.owner}#${a.name} : ${a.type}"
        else -> "${a.owner}#${a.name} ${a.desc}"
    }

private fun status(old: Anchor?, outcome: Outcome): String =
    when (outcome) {
        is Outcome.Missing -> "missing: ${outcome.reason}"
        is Outcome.Ambiguous -> "ambiguous: ${outcome.candidates.joinToString(", ")}"
        is Outcome.Found ->
            when {
                old == null -> "new"
                old == outcome.anchor -> "same"
                else -> "renamed"
            }
    }

private fun diff(
    burp: BurpBuild,
    base: InternalsMap?,
    outcomes: Map<AnchorKey, Outcome>,
    surface: Map<String, List<String>>,
): String = buildString {
    val baseLabel = base?.version ?: "none"
    appendLine(
        "Burp ${burp.version} (${burp.build}) vs ${base?.let { "${it.version} (${it.build})" } ?: "no earlier map"}",
    )
    appendLine()
    appendLine("| anchor | $baseLabel | ${burp.version} | status |")
    appendLine("|---|---|---|---|")
    outcomes.forEach { (key, outcome) ->
        val old = base?.anchors?.get(key.key)
        val now = (outcome as? Outcome.Found)?.anchor
        appendLine("| `${key.key}` | ${show(old)} | ${show(now)} | ${status(old, outcome)} |")
    }
    appendLine()
    appendLine("Montoya surface changes:")
    val lines = surfaceChanges(base?.montoya.orEmpty(), surface, base != null)
    if (lines.isEmpty()) appendLine("(none)") else lines.forEach { appendLine(it) }
}

private fun surfaceChanges(
    old: Map<String, List<String>>,
    now: Map<String, List<String>>,
    hasBase: Boolean,
): List<String> {
    if (!hasBase) return listOf("(no earlier map to compare with)")
    return now.flatMap { (iface, methods) ->
        val before = old[iface].orEmpty().toSet()
        val after = methods.toSet()
        (after - before).sorted().map { "+ $iface.$it" } +
            (before - after).sorted().map { "- $iface.$it" }
    }
}

/** `--check`: the scan must reproduce the build's committed map exactly. */
private fun check(
    maps: File,
    burp: BurpBuild,
    outcomes: Map<AnchorKey, Outcome>,
    surface: Map<String, List<String>>,
): Int {
    val existing = readMap(File(maps, "${burp.build}.json"))
    if (existing == null) {
        println("No map for build ${burp.build} in $maps.")
        return 1
    }
    val problems = ArrayList<String>()
    outcomes.forEach { (key, outcome) ->
        val old = existing.anchors[key.key]
        val now = (outcome as? Outcome.Found)?.anchor
        if (now == null || now != old)
            problems +=
                "${key.key}: map ${show(old)}, scan ${status(old, outcome).let { if (now == null) it else show(now) }}"
    }
    existing.anchors.keys
        .filter { AnchorKey.of(it) == null }
        .forEach { problems += "$it: in the map but not an anchor" }
    if (existing.montoya != surface)
        problems +=
            "Montoya surface: " + surfaceChanges(existing.montoya, surface, true).joinToString("; ")
    if (problems.isEmpty()) {
        println("Map ${burp.build}.json matches the scan: ${outcomes.size} anchors.")
        return 0
    }
    problems.forEach { println(it) }
    return 1
}
