package io.bitbytelab.raijin.bridge

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TrafficRingTest {

    private fun ring(maxEntries: Int = 100, maxBytes: Long = 1_000) =
        TrafficRing<String>(maxEntries, maxBytes) { it.length.toLong() }

    @Test
    fun `items come back in seq order after the cursor`() {
        val r = ring()
        assertEquals(listOf(1L, 2L, 3L), listOf("a", "b", "c").map { r.add(it) })
        val page = r.read(1, 10)
        assertEquals(listOf(2L to "b", 3L to "c"), page.entries)
        assertEquals(0, page.missed)
        assertEquals(3, page.lastSeq)
        assertEquals(listOf(2L to "b"), r.read(1, 1).entries)
    }

    @Test
    fun `the oldest items are evicted by count and reported as missed`() {
        val r = ring(maxEntries = 2)
        listOf("a", "b", "c", "d").forEach { r.add(it) }
        val page = r.read(0, 10)
        assertEquals(listOf(3L to "c", 4L to "d"), page.entries)
        assertEquals(2, page.missed)
        assertEquals(0, r.read(2, 10).missed)
    }

    @Test
    fun `the oldest items are evicted by bytes`() {
        val r = ring(maxBytes = 10)
        r.add("12345")
        r.add("123456")
        r.add("1234")
        val page = r.read(0, 10)
        assertEquals(listOf(2L, 3L), page.entries.map { it.first })
        assertEquals(1, page.missed)
    }

    @Test
    fun `reading past the end returns nothing`() {
        val r = ring()
        r.add("a")
        val page = r.read(5, 10)
        assertTrue(page.entries.isEmpty())
        assertEquals(0, page.missed)
        assertEquals(1, page.lastSeq)
    }

    @Test
    fun `an empty ring after eviction still counts what was lost`() {
        val r = ring(maxBytes = 3)
        r.add("toolong")
        val page = r.read(0, 10)
        assertTrue(page.entries.isEmpty())
        assertEquals(1, page.missed)
    }
}

class FeedItemTest {

    @Test
    fun `scripts, pages and data are analyzable by mime, extension or content type`() {
        assertTrue(FeedItem.isAnalyzable("https://a.example/x", "SCRIPT", null))
        assertTrue(FeedItem.isAnalyzable("https://a.example/app.JS?v=1", "UNRECOGNIZED", null))
        assertTrue(FeedItem.isAnalyzable("https://a.example/main.js.map#x", null, null))
        assertTrue(
            FeedItem.isAnalyzable("https://a.example/data", null, "application/vnd.api+json"),
        )
        assertTrue(FeedItem.isAnalyzable("https://a.example/t", null, "text/plain; charset=utf-8"))
    }

    @Test
    fun `images and binaries are not analyzable`() {
        assertFalse(FeedItem.isAnalyzable("https://a.example/logo.png", "IMAGE_PNG", "image/png"))
        assertFalse(FeedItem.isAnalyzable("https://a.example/x.js.png", null, null))
        assertFalse(
            FeedItem.isAnalyzable("https://a.example/file", null, "application/octet-stream"),
        )
    }
}
