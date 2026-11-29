package io.bitbytelab.raijin.tools

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class ToolCatalogTest {
    private val registered by lazy {
        RegisteredTools().use { r ->
            r.published.tools.values.map { it.tool } to r.members.tools.mapValues { it.value.tool }
        }
    }
    private val published by lazy { registered.first }
    private val catalogFile = File("src/main/resources/catalog/tools.json")
    private val prettyJson = Json {
        prettyPrint = true
        prettyPrintIndent = "  "
    }

    @Test
    fun `every published tool is in exactly one domain`() {
        val names = published.map { it.name }
        for (name in names) {
            val owners = ToolDomains.DOMAINS.filter { name in it.tools }.map { it.name }
            assertEquals(1, owners.size, "$name must be in exactly one domain, is in $owners")
        }
    }

    @Test
    fun `every domain tool is published`() {
        val names = published.map { it.name }.toSet()
        val missing =
            ToolDomains.DOMAINS.flatMap { d ->
                d.tools.filter { it !in names }.map { "${d.name}/$it" }
            }
        assertTrue(missing.isEmpty(), "domain tools not published: $missing")
    }

    @Test
    fun `every domain skill ships`() {
        ToolDomains.DOMAINS.forEach {
            assertTrue(
                File("crates/cli/src/skills/${it.skill}/SKILL.md").isFile,
                "${it.name}: unknown skill ${it.skill}",
            )
        }
    }

    @Test
    fun `every published tool carries annotations from consistent hint sets`() {
        published.forEach { assertTrue(it.annotations != null, "${it.name} has no annotations") }
        val names = published.map { it.name }.toSet()
        for (set in listOf(ToolHints.READ_ONLY, ToolHints.DESTRUCTIVE, ToolHints.OPEN_WORLD)) {
            assertEquals(emptySet(), set - names, "hints name unpublished tools")
        }
        assertEquals(emptySet(), ToolHints.READ_ONLY intersect ToolHints.DESTRUCTIVE)
        assertEquals(emptySet(), ToolHints.READ_ONLY intersect ToolHints.OPEN_WORLD)
    }

    @Test
    fun `each action of a grouped tool carries its own annotations`() {
        val actions = ToolConsolidation.actionCatalog(registered.second)
        fun hint(tool: String, action: String, name: String): Boolean? =
            actions
                .getValue(tool)
                .getValue(action)
                .jsonObject
                .getValue("annotations")
                .jsonObject[name]
                ?.jsonPrimitive
                ?.booleanOrNull
        assertEquals(true, hint("scope", "list", "readOnlyHint"))
        assertEquals(false, hint("scope", "list", "destructiveHint"))
        assertEquals(false, hint("scope", "remove", "readOnlyHint"))
        assertEquals(true, hint("scope", "remove", "destructiveHint"))
    }

    @Test
    fun `every read-only action names an action of its group`() {
        val groups = ToolConsolidation.GROUPS.associate { it.tool to it.actions.keys }
        val unknown =
            ToolHints.READ_ONLY_ACTIONS.flatMap { (tool, actions) ->
                actions.filter { it !in groups[tool].orEmpty() }.map { "$tool.$it" }
            }
        assertEquals(emptyList(), unknown)
    }

    @Test
    fun `the committed catalog matches the published tools`() {
        val expected = ToolDomains.catalogJson(published, registered.second)
        if (System.getenv("RAIJIN_UPDATE_CATALOG") == "1") {
            catalogFile.parentFile.mkdirs()
            catalogFile.writeText(prettyJson.encodeToString(expected) + "\n")
            return
        }
        val committed =
            if (catalogFile.isFile) Json.parseToJsonElement(catalogFile.readText()) else null
        if (committed != expected) {
            fail(
                "catalog/tools.json is stale: run RAIJIN_UPDATE_CATALOG=1 ./gradlew test --tests '*ToolCatalogTest'",
            )
        }
    }
}
