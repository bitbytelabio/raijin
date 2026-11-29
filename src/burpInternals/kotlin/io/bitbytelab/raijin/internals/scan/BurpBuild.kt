package io.bitbytelab.raijin.internals.scan

import java.io.File
import java.net.URLClassLoader
import org.objectweb.asm.Opcodes

/** The Burp release a jar is: `major.minor` (2026.11.3) and Montoya's `buildNumber()`. */
data class BurpBuild(val version: String, val build: Long) {
    companion object {
        private const val VERSION_IFACE = "burp/api/montoya/core/Version"

        /**
         * Instantiates Burp's own Montoya `Version` (the implementation with a public no-argument
         * constructor) in an isolated class loader. Null when it cannot: pass `--build` and
         * `--version` instead.
         */
        fun read(jar: File, ix: JarIndex): BurpBuild? {
            val impl =
                ix.directImplementors(VERSION_IFACE).firstOrNull { c ->
                    c.access and Opcodes.ACC_INTERFACE == 0 &&
                        c.methods.any {
                            it.name == "<init>" &&
                                it.desc == "()V" &&
                                it.access and Opcodes.ACC_PUBLIC != 0
                        }
                } ?: return null
            return try {
                URLClassLoader(arrayOf(jar.toURI().toURL()), null).use { loader ->
                    val v =
                        Class.forName(JarIndex.dotted(impl.name), true, loader)
                            .getConstructor()
                            .newInstance()
                    fun call(name: String): Any? = v.javaClass.getMethod(name).invoke(v)
                    BurpBuild("${call("major")}.${call("minor")}", call("buildNumber") as Long)
                }
            } catch (e: Throwable) {
                System.err.println("Could not read the build from ${impl.name}: $e")
                null
            }
        }
    }
}
