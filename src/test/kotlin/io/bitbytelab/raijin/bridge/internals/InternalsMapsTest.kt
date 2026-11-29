package io.bitbytelab.raijin.bridge.internals

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Every shipped name map loads, matches its index entry and names every [AnchorKey]. */
class InternalsMapsTest {

    @Test
    fun `every index entry has a map for its build with every anchor of the right kind`() {
        InternalsMaps.index().forEach { entry ->
            val map = assertNotNull(InternalsMaps.load(entry.build), "no map file ${entry.file}")
            assertEquals(entry.build, map.build, entry.file)
            assertEquals(entry.version, map.version, entry.file)
            AnchorKey.entries.forEach { key ->
                val anchor = assertNotNull(map.anchors[key.key], "${entry.file}: no ${key.key}")
                when (key.kind) {
                    AnchorKey.Kind.FIELD ->
                        assertTrue(
                            anchor.type != null && anchor.desc == null,
                            "${key.key} is a field",
                        )
                    AnchorKey.Kind.METHOD ->
                        assertTrue(
                            anchor.desc != null && anchor.type == null,
                            "${key.key} is a method",
                        )
                }
            }
            val unknown = map.anchors.keys.filter { AnchorKey.of(it) == null }
            assertTrue(unknown.isEmpty(), "${entry.file}: unknown anchors $unknown")
        }
    }

    @Test
    fun `the index is sorted by build and names each build once`() {
        val builds = InternalsMaps.index().map { it.build }
        assertEquals(builds.sorted(), builds)
        assertEquals(builds.distinct(), builds)
    }
}
