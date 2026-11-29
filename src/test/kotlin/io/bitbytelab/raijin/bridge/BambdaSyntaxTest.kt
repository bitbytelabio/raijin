package io.bitbytelab.raijin.bridge

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class BambdaSyntaxTest {

    @Test
    fun `a body that does not parse is reported at its own line`() {
        val problems = assertNotNull(BambdaSyntax.check("return (((;"))
        assertTrue(problems.isNotEmpty())
        assertEquals(1, problems.first().line)
    }

    @Test
    fun `a body that parses has no problems, whatever its types`() {
        assertEquals(emptyList(), BambdaSyntax.check("return requestResponse.hasResponse();"))
        assertEquals(
            emptyList(),
            BambdaSyntax.check(
                "if (requestResponse.hasResponse()) {\n  return true;\n}\nreturn false;",
            ),
        )
    }
}
