package io.bitbytelab.raijin.bridge

import java.net.URI
import java.util.Locale
import javax.tools.Diagnostic
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.SimpleJavaFileObject
import javax.tools.ToolProvider

/**
 * Parse-only check of a Bambda's lambda body. Burp does not compile a Bambda when it imports one,
 * so a body that is not even Java would be stored as if it were fine. Burp compiles Bambdas with
 * the runtime's own Java compiler, so that compiler is there to parse with.
 *
 * Only syntax is checked: the body is parsed as a method body, never attributed, so Burp's types
 * (requestResponse, AuditResult, ...) and type errors play no part.
 */
internal object BambdaSyntax {

    /** A syntax error, at a [line] and [column] of the Bambda source (both 1-based). */
    data class Problem(val line: Int, val column: Int, val message: String)

    private const val MAX_PROBLEMS = 10
    private const val PREFIX = "class RaijinBambda { Object raijinBambda() {\n"
    private const val JAVAC_TASK = "com.sun.source.util.JavacTask"

    /**
     * The syntax errors of [source] as a method body: empty when it parses, null when this runtime
     * has no Java compiler or the compiler could not run (not checked).
     */
    fun check(source: String): List<Problem>? {
        val compiler = ToolProvider.getSystemJavaCompiler() ?: return null
        return try {
            val file =
                object :
                    SimpleJavaFileObject(
                        URI.create("string:///RaijinBambda.java"),
                        JavaFileObject.Kind.SOURCE,
                    ) {
                    override fun getCharContent(ignoreEncodingErrors: Boolean): CharSequence =
                        "$PREFIX$source\n} }"
                }
            val collector = DiagnosticCollector<JavaFileObject>()
            val task =
                compiler.getTask(null, null, collector, listOf("-proc:none"), null, listOf(file))
            // Burp's extension class loader does not see jdk.compiler (com.sun.source.*), so
            // JavacTask is reached through the loader that defined the compiler.
            Class.forName(JAVAC_TASK, false, compiler.javaClass.classLoader)
                .getMethod("parse")
                .invoke(task)
            collector.diagnostics
                .asSequence()
                .filter { it.kind == Diagnostic.Kind.ERROR }
                .take(MAX_PROBLEMS)
                .map { d ->
                    Problem(
                        (d.lineNumber - 1).toInt().coerceAtLeast(1),
                        d.columnNumber.toInt(),
                        d.getMessage(Locale.ROOT),
                    )
                }
                .toList()
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            null
        }
    }
}
