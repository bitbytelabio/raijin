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
}
