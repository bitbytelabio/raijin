package io.bitbytelab.raijin.bridge.internals

import burp.api.montoya.MontoyaApi
import java.lang.reflect.Field
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Proxy
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** Why an internals-backed action cannot run: [code] is `not_supported` or `tool_failed`. */
class InternalsUnavailable(message: String, val code: String) : Exception(message)

/**
 * What Montoya leaves out, read from and done through Burp's own objects by reflection.
 *
 * Burp's classes are obfuscated and renamed in every build, so each member Raijin uses
 * ([AnchorKey]) is looked up in the name map shipped for the running build ([InternalsMaps]). On a
 * build without a map every action fails with `not_supported`; when the map names a member the
 * running Burp does not have, with `tool_failed`. Adding a map for a new Burp:
 * docs/dev/burp-internals.md.
 */
class BurpInternals(private val api: MontoyaApi) {

    /** Montoya's `Version.buildNumber()`, or null when Burp does not say. */
    val build: Long? by lazy {
        try {
            api.burpSuite().version().buildNumber()
        } catch (_: Throwable) {
            null
        }
    }

    /** The name map for [build], or null when Raijin ships none. */
    val map: InternalsMap? by lazy { build?.let(InternalsMaps::load) }

    private val burpVersion: String? by lazy {
        try {
            api.burpSuite().version().let { "${it.major()}.${it.minor()}" }
        } catch (_: Throwable) {
            null
        }
    }

    private val loader: ClassLoader? by lazy { api.javaClass.classLoader }

    private val fields = ConcurrentHashMap<AnchorKey, Field>()
    private val methods = ConcurrentHashMap<AnchorKey, Method>()

    // ---- resolving ----------------------------------------------------------------------------

    private fun anchor(key: AnchorKey): Anchor {
        val m = map ?: throw notSupported()
        return m.anchors[key.key] ?: throw changed(key, "the name map has no entry")
    }

    private fun owner(key: AnchorKey, a: Anchor): Class<*> =
        try {
            Class.forName(a.owner, false, loader)
        } catch (_: ClassNotFoundException) {
            throw changed(key, "no class ${a.owner}")
        } catch (e: LinkageError) {
            throw changed(key, "class ${a.owner} does not load: $e")
        }

    /** The field [key] names, accessible. */
    fun field(key: AnchorKey): Field =
        fields[key]
            ?: run {
                val a = anchor(key)
                val f =
                    try {
                        owner(key, a).getDeclaredField(a.name)
                    } catch (_: NoSuchFieldException) {
                        throw changed(key, "no field ${a.owner}#${a.name}")
                    }
                if (f.type.name != a.type) {
                    throw changed(key, "${a.owner}#${a.name} is a ${f.type.name}, not ${a.type}")
                }
                f.isAccessible = true
                fields.putIfAbsent(key, f) ?: f
            }

    /** The method [key] names, accessible. */
    fun method(key: AnchorKey): Method =
        methods[key]
            ?: run {
                val a = anchor(key)
                val m =
                    owner(key, a).declaredMethods.firstOrNull {
                        it.name == a.name && descriptor(it) == a.desc
                    } ?: throw changed(key, "no method ${a.owner}#${a.name}${a.desc}")
                m.isAccessible = true
                methods.putIfAbsent(key, m) ?: m
            }

    /** The value of field [key] of [obj]. */
    fun read(obj: Any, key: AnchorKey): Any? {
        val f = field(key)
        if (!f.declaringClass.isInstance(obj)) {
            throw changed(key, "expected a ${f.declaringClass.name}, found a ${obj.javaClass.name}")
        }
        return f.get(obj)
    }

    /** Calls method [key] on [obj] (null for a static method); Burp's own exception is rethrown. */
    fun call(obj: Any?, key: AnchorKey, vararg args: Any?): Any? {
        val m = method(key)
        if (!Modifier.isStatic(m.modifiers) && !m.declaringClass.isInstance(obj)) {
            throw changed(
                key,
                "expected a ${m.declaringClass.name}, found a ${obj?.javaClass?.name ?: "null"}",
            )
        }
        return try {
            m.invoke(obj, *args)
        } catch (e: InvocationTargetException) {
            throw e.cause ?: e
        }
    }

    /** Whether [obj] is an instance of the class declaring field or method [key]. */
    fun isOwner(obj: Any, key: AnchorKey): Boolean =
        when (key.kind) {
            AnchorKey.Kind.FIELD -> field(key).declaringClass.isInstance(obj)
            AnchorKey.Kind.METHOD -> method(key).declaringClass.isInstance(obj)
        }

    /**
     * Burp's own object behind the Montoya object [o]: follows reflective proxies, the
     * `AtomicReference` holder Montoya services extend, `burp.Proxyable` and logging decorators (a
     * single field typed as a Montoya interface the class implements), at most 8 hops. Stops early
     * at an instance of the class that declares [stopAt].
     */
    fun unwrap(o: Any, stopAt: AnchorKey? = null): Any {
        var cur = o
        repeat(8) {
            if (stopAt != null && isOwner(cur, stopAt)) return cur
            cur = unwrapOnce(cur) ?: return cur
        }
        return cur
    }

    private fun unwrapOnce(o: Any): Any? {
        if (Proxy.isProxyClass(o.javaClass)) {
            return read(Proxy.getInvocationHandler(o), AnchorKey.MONTOYA_PROXY_TARGET)
        }
        if (field(AnchorKey.MONTOYA_WRAPPER_REF).declaringClass.isInstance(o)) {
            return (read(o, AnchorKey.MONTOYA_WRAPPER_REF) as AtomicReference<*>).get()
        }
        if (allInterfaces(o.javaClass).any { it.name == "burp.Proxyable" }) {
            val inner = o.javaClass.getMethod("proxiedObject").invoke(o)
            if (inner != null && inner !== o) return inner
        }
        val implemented = allInterfaces(o.javaClass).filter { it.name.startsWith(MONTOYA) }.toSet()
        val decorated =
            o.javaClass.declaredFields.filter {
                !Modifier.isStatic(it.modifiers) && it.type in implemented
            }
        if (decorated.size == 1) {
            return decorated[0].apply { isAccessible = true }.get(o)
        }
        return null
    }

    // ---- results --------------------------------------------------------------------------------

    /** Runs [block], turning any failure into [InternalsUnavailable]. */
    fun <T> guard(block: () -> T): Result<T> =
        try {
            Result.success(block())
        } catch (e: InternalsUnavailable) {
            Result.failure(e)
        } catch (e: Throwable) {
            Result.failure(InternalsUnavailable("Burp internals call failed: $e", "tool_failed"))
        }

    /** The error result for [e]: message, code, the running build and the supported builds. */
    fun errorJson(e: InternalsUnavailable): JsonObject = buildJsonObject {
        put("error", e.message)
        put("code", e.code)
        put("burp_build", build)
        put("burp_version", map?.version ?: burpVersion)
        put("supported_builds", supportedBuilds())
    }

    /**
     * `burp.internals`: the running build, whether Raijin has its map, and each anchor `ok` or why
     * it does not resolve (nothing is invoked).
     */
    fun status(): JsonObject = buildJsonObject {
        put("burp_version", burpVersion)
        put("burp_build", build)
        put("supported", map != null)
        put("map_version", map?.version)
        put("supported_builds", supportedBuilds())
        put(
            "anchors",
            buildJsonObject {
                AnchorKey.entries.forEach { key ->
                    val outcome =
                        try {
                            when (key.kind) {
                                AnchorKey.Kind.FIELD -> field(key)
                                AnchorKey.Kind.METHOD -> method(key)
                            }
                            "ok"
                        } catch (e: InternalsUnavailable) {
                            e.message
                        } catch (e: Throwable) {
                            e.toString()
                        }
                    put(key.key, outcome)
                }
            },
        )
    }

    // ---- crawl end ------------------------------------------------------------------------------

    /**
     * Whether [crawl] (Montoya's `Crawl`) has ended, by Burp's task state; null when the state
     * cannot be read, so the caller falls back to the idle heuristic.
     */
    fun crawlEnded(crawl: Any): Boolean? =
        try {
            val task = read(unwrap(crawl, AnchorKey.CRAWL_TASK), AnchorKey.CRAWL_TASK)
            task?.let { call(it, AnchorKey.TASK_ENDED) as? Boolean }
        } catch (_: Throwable) {
            null
        }

    // ---- errors ---------------------------------------------------------------------------------

    private fun supportedBuilds() = buildJsonArray {
        InternalsMaps.index().forEach { add(kotlinx.serialization.json.JsonPrimitive(it.label())) }
    }

    private fun notSupported() =
        InternalsUnavailable(
            "Burp build ${build ?: "unknown"} (${burpVersion ?: "unknown version"}) has no Raijin " +
                "name map; supported: " +
                InternalsMaps.index().joinToString(", ") { it.label() }.ifEmpty { "none" } +
                ". See burp.internals.",
            "not_supported",
        )

    private fun changed(key: AnchorKey, detail: String) =
        InternalsUnavailable("Burp internals changed for ${key.key}: $detail", "tool_failed")

    companion object {
        private const val MONTOYA = "burp.api.montoya."

        /** The JVM descriptor of [m], e.g. `(Ljava/util/Collection;)V`. */
        fun descriptor(m: Method): String =
            m.parameterTypes.joinToString("", "(", ")") { descriptor(it) } +
                descriptor(m.returnType)

        fun descriptor(c: Class<*>): String =
            when {
                c == Void.TYPE -> "V"
                c == java.lang.Boolean.TYPE -> "Z"
                c == java.lang.Byte.TYPE -> "B"
                c == java.lang.Character.TYPE -> "C"
                c == java.lang.Short.TYPE -> "S"
                c == Integer.TYPE -> "I"
                c == java.lang.Long.TYPE -> "J"
                c == java.lang.Float.TYPE -> "F"
                c == java.lang.Double.TYPE -> "D"
                c.isArray -> c.name.replace('.', '/')
                else -> "L" + c.name.replace('.', '/') + ";"
            }

        private fun allInterfaces(c: Class<*>): Set<Class<*>> {
            val out = LinkedHashSet<Class<*>>()
            fun walk(k: Class<*>?) {
                if (k == null) return
                k.interfaces.forEach { if (out.add(it)) walk(it) }
                walk(k.superclass)
            }
            walk(c)
            return out
        }
    }
}
