package io.bitbytelab.raijin.bridge

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ScanProgressTest {

    @Test
    fun `idle time counts from the last change of the counters`() {
        var clock = 1_000L
        val progress = ScanProgress { clock }

        assertEquals(0L, progress.idleMs(listOf(5, 0, 1, null)))
        clock += 60_000
        assertEquals(60_000L, progress.idleMs(listOf(5, 0, 1, null)))
        clock += 10_000
        assertEquals(0L, progress.idleMs(listOf(6, 0, 1, null)))
        clock += 30_000
        assertEquals(30_000L, progress.idleMs(listOf(6, 0, 1, null)))
    }

    @Test
    fun `a task ends by Burp's status or by standing still, unless paused or waiting`() {
        val limit = ScanProgress.IDLE_LIMIT_MS
        assertEquals("status", ScanProgress.endedBy("Finished", 0))
        assertEquals("idle", ScanProgress.endedBy("Auditing", limit))
        assertEquals("idle", ScanProgress.endedBy(null, limit))
        assertNull(ScanProgress.endedBy("running", limit - 1))
        assertNull(ScanProgress.endedBy("Paused", limit * 10))
        assertNull(ScanProgress.endedBy("Waiting to start", limit * 10))
    }

    @Test
    fun `a crawl ends as soon as Burp's task state says so, without waiting to stand still`() {
        val limit = ScanProgress.IDLE_LIMIT_MS
        assertEquals("task_state", ScanProgress.endedBy(null, 0, taskEnded = true))
        assertNull(ScanProgress.endedBy(null, limit - 1, taskEnded = false))
        assertEquals("idle", ScanProgress.endedBy(null, limit, taskEnded = null))
    }

    @Test
    fun `on a Burp build other than the pinned one the task state is not read`() {
        val crawl =
            object {
                @Suppress("unused") val Zs = Any()
            }
        assertNull(BurpInternals.crawlEnded(crawl, BurpInternals.BUILD + 1))
        assertNull(BurpInternals.crawlEnded(crawl, null))
        // The pinned build, but objects without Burp's names: no crash, no answer.
        assertNull(BurpInternals.crawlEnded(crawl, BurpInternals.BUILD))
    }
}
