package io.bitbytelab.raijin.internals.scan

import java.io.File
import java.util.zip.ZipFile
import org.objectweb.asm.ClassReader
import org.objectweb.asm.Handle
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.AnnotationNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.FieldNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode

/**
 * Burp's own classes (`burp/`, `net/portswigger/`, `com/google/inject/`) of a `burpsuite.jar`, as
 * ASM trees, with the lookups the fingerprints need. Names are internal (`burp/Zru`).
 */
class JarIndex(jar: File) {
    val classes: Map<String, ClassNode>

    private val implementorsOf = HashMap<String, MutableList<ClassNode>>()
    private val subclassesOf = HashMap<String, MutableList<ClassNode>>()

    init {
        val out = HashMap<String, ClassNode>(40_000)
        ZipFile(jar).use { zip ->
            for (entry in zip.entries()) {
                val name = entry.name
                if (!name.endsWith(".class") || PREFIXES.none { name.startsWith(it) }) continue
                val node = ClassNode()
                zip.getInputStream(entry).use {
                    ClassReader(it.readBytes())
                        .accept(node, ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
                }
                out[node.name] = node
            }
        }
        classes = out
        out.values.forEach { c ->
            c.interfaces.forEach { implementorsOf.getOrPut(it) { ArrayList() } += c }
            c.superName?.let { subclassesOf.getOrPut(it) { ArrayList() } += c }
        }
    }

    fun cls(name: String): ClassNode? = classes[name]

    fun isInterface(name: String): Boolean =
        cls(name)?.let { it.access and Opcodes.ACC_INTERFACE != 0 } ?: false

    /** Classes naming [iface] directly in their `implements` clause. */
    fun directImplementors(iface: String): List<ClassNode> = implementorsOf[iface].orEmpty()

    /**
     * Non-interface classes that implement [iface], directly, through a super-interface or a
     * superclass.
     */
    fun implementors(iface: String): List<ClassNode> {
        val seen = LinkedHashSet<ClassNode>()
        val queue = ArrayDeque(listOf(iface))
        val visited = HashSet<String>()
        while (queue.isNotEmpty()) {
            val n = queue.removeFirst()
            if (!visited.add(n)) continue
            (implementorsOf[n].orEmpty() + subclassesOf[n].orEmpty()).forEach { c ->
                if (c.access and Opcodes.ACC_INTERFACE == 0) seen += c
                queue += c.name
            }
        }
        return seen.toList()
    }

    /** Whether [cls] is [target] or extends or implements it (within the index). */
    fun isSubtype(name: String, target: String): Boolean {
        if (name == target) return true
        val node = cls(name) ?: return false
        return (listOfNotNull(node.superName) + node.interfaces).any { isSubtype(it, target) }
    }

    /** [name]'s super-interfaces, transitively (not [name] itself). */
    fun superInterfaces(name: String): Set<String> {
        val out = LinkedHashSet<String>()
        fun walk(n: String) {
            val node = cls(n) ?: return
            node.interfaces.forEach { if (out.add(it)) walk(it) }
            node.superName?.let { walk(it) }
        }
        walk(name)
        return out
    }

    fun instanceFields(c: ClassNode): List<FieldNode> =
        c.fields.filter { it.access and Opcodes.ACC_STATIC == 0 }

    fun method(c: ClassNode, name: String, desc: String): MethodNode? =
        c.methods.firstOrNull { it.name == name && it.desc == desc }

    /**
     * The class or interface that declares [name][desc] as seen from [owner]: [owner] itself, else
     * its superclasses, else its super-interfaces.
     */
    fun declaringOwner(owner: String, name: String, desc: String): String? {
        var c: String? = owner
        while (c != null) {
            val node = cls(c) ?: break
            if (method(node, name, desc) != null) return c
            c = node.superName
        }
        return superInterfaces(owner).firstOrNull { i ->
            cls(i)?.let { method(it, name, desc) } != null
        }
    }

    fun invokes(m: MethodNode): List<MethodInsnNode> =
        m.instructions.filterIsInstance<MethodInsnNode>()

    fun fieldReads(m: MethodNode): List<FieldInsnNode> =
        m.instructions.filterIsInstance<FieldInsnNode>().filter { it.opcode == Opcodes.GETFIELD }

    /** Methods named [name] in any class, with their class. */
    fun methodsNamed(name: String): List<Pair<ClassNode, MethodNode>> =
        classes.values.flatMap { c -> c.methods.filter { it.name == name }.map { c to it } }

    /** Implementation methods of the lambdas and method references [m] creates. */
    fun bootstrapTargets(m: MethodNode): List<Handle> =
        m.instructions.filterIsInstance<InvokeDynamicInsnNode>().mapNotNull { indy ->
            indy.bsmArgs.filterIsInstance<Handle>().firstOrNull()
        }

    /** Whether [c] carries an annotation with the enum value [enumType].[constant] anywhere. */
    fun annotatedWith(c: ClassNode, enumType: String, constant: String): Boolean =
        (c.visibleAnnotations.orEmpty() + c.invisibleAnnotations.orEmpty()).any {
            annotationHas(it, "L$enumType;", constant)
        }

    private fun annotationHas(a: AnnotationNode, enumDesc: String, constant: String): Boolean {
        fun valueHas(v: Any?): Boolean =
            when (v) {
                is Array<*> -> v.size == 2 && v[0] == enumDesc && v[1] == constant
                is List<*> -> v.any(::valueHas)
                is AnnotationNode -> annotationHas(v, enumDesc, constant)
                else -> false
            }
        return a.values.orEmpty().any(::valueHas)
    }

    /** Whether enum class [name] declares the constant [constant]. */
    fun enumHas(name: String, constant: String): Boolean =
        cls(name)?.let { c ->
            c.access and Opcodes.ACC_ENUM != 0 &&
                c.fields.any { it.name == constant && it.access and Opcodes.ACC_ENUM != 0 }
        } ?: false

    companion object {
        private val PREFIXES = listOf("burp/", "net/portswigger/", "com/google/inject/")

        fun AbstractInsnNode.isCode(): Boolean = opcode >= 0

        /** `burp/Zru` from `Lburp/Zru;`; null for primitives and arrays. */
        fun objectType(desc: String): String? =
            Type.getType(desc).takeIf { it.sort == Type.OBJECT }?.internalName

        fun returnType(desc: String): String? = objectType(Type.getReturnType(desc).descriptor)

        /** `burp.Zru` from `burp/Zru`. */
        fun dotted(internal: String): String = internal.replace('/', '.')
    }
}
