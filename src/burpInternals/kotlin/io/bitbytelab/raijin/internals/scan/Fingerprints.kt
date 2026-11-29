package io.bitbytelab.raijin.internals.scan

import io.bitbytelab.raijin.bridge.internals.Anchor
import io.bitbytelab.raijin.bridge.internals.AnchorKey
import io.bitbytelab.raijin.bridge.internals.AnchorKey.*
import io.bitbytelab.raijin.internals.scan.JarIndex.Companion.dotted
import io.bitbytelab.raijin.internals.scan.JarIndex.Companion.isCode
import io.bitbytelab.raijin.internals.scan.JarIndex.Companion.objectType
import io.bitbytelab.raijin.internals.scan.JarIndex.Companion.returnType
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.FieldNode
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.LookupSwitchInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TableSwitchInsnNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode

/** What one fingerprint found. */
sealed interface Outcome {
    data class Found(val anchor: Anchor) : Outcome

    data class Missing(val reason: String) : Outcome

    data class Ambiguous(val candidates: List<String>) : Outcome
}

private class NoMatch(val outcome: Outcome) : Exception(outcome.toString(), null, false, false)

/**
 * The structural rules that find each [AnchorKey] in a Burp jar. Burp's strings are encrypted and
 * its names change every build, so the rules start from what stays: Montoya interface and method
 * names, JDK types, `lambda$<method>$N` names, enum constants (`burp.agentic.tool.McpBurpTool`,
 * `JAVA_LOCAL_JAR`) and the shape of the code. The table in docs/dev/burp-internals.md says the
 * rule of each anchor in words.
 */
class Fingerprints(private val ix: JarIndex) {

    /** Every anchor, in [AnchorKey] order. */
    fun resolveAll(): Map<AnchorKey, Outcome> =
        AnchorKey.entries.associateWith { key ->
            try {
                Outcome.Found(rule(key))
            } catch (e: NoMatch) {
                e.outcome
            }
        }

    private fun rule(key: AnchorKey): Anchor =
        when (key) {
            MONTOYA_PROXY_TARGET -> field(proxyTarget)
            MONTOYA_WRAPPER_REF -> field(wrapperRef)
            CRAWL_TASK -> field(crawlImpl to crawlTaskField)
            TASK_ENDED -> method(pauseSteps.ended)
            TASK_ID -> method(crawlTaskId)
            TASK_PAUSED -> method(pauseSteps.paused)
            TASK_PAUSE -> method(pauseSteps.action)
            TASK_RESUME -> method(resumeSteps.action)
            TASK_CANCELLED -> taskCancelled
            TASK_CAPTION -> taskCaption
            TASK_TYPE -> method(taskType.first)
            TASK_TYPE_ID -> method(taskType.second)
            SCANNER_DASHBOARD -> field(scannerDashboard)
            DASHBOARD_ENGINE -> field(dashboardEngine)
            ENGINE_TASKS -> declared(engineIface, "()Ljava/util/List;")
            TASK_CANCEL -> taskCancel
            DASHBOARD_PANEL -> method(dashboardPanel)
            PANEL_DELETE_TASK -> method(panelDeleteTask)
            COOKIEJAR_STORE -> field(cookieJarStore)
            COOKIEJAR_MAP -> field(cookieJarMap)
            COOKIE_NAME -> method(cookieGetter("name"))
            COOKIE_VALUE -> method(cookieGetter("value"))
            COOKIE_DOMAIN -> method(cookieGetter("domain"))
            COOKIE_PATH -> method(cookieGetter("path"))
            COOKIE_EXPIRY -> method(cookieGetter("expiration"))
            COOKIE_SET_SECURE -> cookieSetter(SECURE_HASH)
            COOKIE_SET_HTTP_ONLY -> cookieSetter(HTTP_ONLY_HASH)
            COOKIE_SECURE -> cookieFlag(SECURE_HASH)
            COOKIE_HTTP_ONLY -> cookieFlag(HTTP_ONLY_HASH)
            BCHECKS_REGISTRY -> field(bchecksRegistry)
            REGISTRY_IMPORTER -> field(registryImporter)
            REGISTRY_EXTENSIONS -> field(registryExtensions)
            IMPORTER_STORE -> field(importerStore)
            BCHECK_STORE_LIST -> declared(bcheckStoreIface, OBSERVABLE_LIST)
            BCHECK_STORE_DELETE -> bcheckStoreDelete
            BCHECK_ID -> method(bcheckId)
            BCHECK_NAME -> method(bcheckName)
            BCHECK_FILE -> declared(bcheckModel, "()Ljava/nio/file/Path;")
            BCHECK_SCRIPT -> method(bcheckListing.first)
            BCHECK_LOADED -> method(bcheckListing.second)
            BAMBDA_STORE -> field(bambdaStore)
            BAMBDA_STORE_LIST -> declared(bambdaStoreIface, OBSERVABLE_LIST)
            BAMBDA_STORE_DELETE -> bambdaStoreDelete
            PROXY_HISTORY_SOURCE -> field(historySource)
            HISTORY_SOURCE_TOOL -> field(historyChain.tool)
            PROXY_TOOL_HISTORY_MODEL -> method(historyChain.model)
            HISTORY_MODEL_LIST -> method(historyChain.list)
            HISTORY_ITEM_ENTRY -> field(historyItemEntry)
            HISTORY_ENTRY_ROW -> field(historyEntryRow)
            SITEMAP_ISSUES -> field(siteMapIssues)
            ISSUES_LIST -> declared(issueStore, "(Ljava/util/function/Predicate;)Ljava/util/List;")
            ISSUES_DELETE -> method(issueDelete)
            ISSUES_UPDATED -> method(severityChange.updated)
            ISSUE_INNER -> field(issueInner)
            ISSUE_SERIAL -> method(issueSerial)
            ISSUE_SEVERITY -> method(severityChange.read)
            ISSUE_SET_SEVERITY -> method(severityChange.write)
            ISSUE_CONFIDENCE -> method(confidenceChange.read)
            ISSUE_SET_CONFIDENCE -> method(confidenceChange.write)
            ISSUE_SEVERITY_OF -> converter(SEVERITY)
            ISSUE_CONFIDENCE_OF -> converter(CONFIDENCE)
            SITEMAP_TARGET -> field(siteMapTarget.first)
            TARGET_STORE -> field(siteMapTarget.second)
            SITEMAP_STORE_HOSTS -> siteMapHosts
            SITEMAP_STORE_REMOVE -> siteMapRemove
            SITEMAP_STORE_WALK -> siteMapWalk
            SITEMAP_ENTRY_URL -> method(siteMapEntryUrl)
            EXTENSIONS_LIST -> extensionsList
            EXTENSION_TYPE -> extensionType
            EXTENSION_NAME -> extensionName
            EXTENSION_FILE -> field(extensionFile)
            EXTENSION_LOADED -> extensionLoaded
            ORGANIZER_STORE -> field(organizerStore)
            ORGANIZER_STORE_LIST -> organizerStoreList
            ORGANIZER_ITEM_ID -> method(organizerItemId)
            ORGANIZER_MODEL -> field(organizerModel)
            ORGANIZER_MODEL_REMOVE -> organizerModelMethod("lambda\$removeEntries\$0")
            ORGANIZER_MODEL_SET_STATUS -> organizerModelMethod("lambda\$setEntriesStatus\$0")
            REPEATER_TOOL -> field(repeaterTool)
            REPEATER_TOOL_UI -> field(repeaterToolUi)
            REPEATER_UI_MANAGER -> field(repeaterUiManager.first to repeaterUiManager.second)
            REPEATER_MANAGER_TABS -> field(repeaterUiManager.third)
            REPEATER_TAB_TITLE -> repeaterTabTitle
            REPEATER_TAB_REQUEST -> repeaterTabRequest.first
            MESSAGE_BYTES -> repeaterTabRequest.second
            BYTES_ARRAY -> bytesArray
        }

    // ---- Montoya wrappers
    // ------------------------------------------------------------------------

    /**
     * Montoya's reflective proxy handler: its `invoke` checks `burp.Proxyable` and forwards to an
     * `Object` field.
     */
    private val proxyTarget: Pair<ClassNode, FieldNode> by lazy {
        one(
            "InvocationHandler forwarding to an Object field and checking burp/Proxyable",
            ix.directImplementors("java/lang/reflect/InvocationHandler").mapNotNull { c ->
                val inv = ix.method(c, "invoke", INVOKE_DESC) ?: return@mapNotNull null
                val checksProxyable =
                    inv.instructions.any {
                        it is TypeInsnNode &&
                            it.opcode == Opcodes.INSTANCEOF &&
                            it.desc == PROXYABLE
                    }
                val forwards =
                    ix.invokes(inv).any {
                        it.owner == "java/lang/reflect/Method" && it.name == "invoke"
                    }
                if (!checksProxyable || !forwards) return@mapNotNull null
                ix.fieldReads(inv)
                    .filter { it.owner == c.name && it.desc == "Ljava/lang/Object;" }
                    .map { it.name }
                    .distinct()
                    .singleOrNull()
                    ?.let { name -> c to c.fields.first { it.name == name } }
            },
        ) {
            it.first.name
        }
    }

    /** The abstract holder Montoya services extend: its only instance field, an AtomicReference. */
    private val wrapperRef: Pair<ClassNode, FieldNode> by lazy {
        val scanners = ix.implementors(MONTOYA_SCANNER)
        one(
            "abstract AtomicReference holder above a Montoya Scanner",
            ix.classes.values.mapNotNull { c ->
                if (
                    c.access and Opcodes.ACC_ABSTRACT == 0 ||
                        c.access and Opcodes.ACC_INTERFACE != 0
                ) {
                    return@mapNotNull null
                }
                val f = ix.instanceFields(c).singleOrNull() ?: return@mapNotNull null
                if (f.desc != "Ljava/util/concurrent/atomic/AtomicReference;")
                    return@mapNotNull null
                if (scanners.none { it.name != c.name && ix.isSubtype(it.name, c.name) }) {
                    return@mapNotNull null
                }
                c to f
            },
        ) {
            it.first.name
        }
    }

    /**
     * Burp's own implementation of Montoya interface [montoya]: implements it directly, holds no
     * field of that type (a decorator would), is not one of the AtomicReference holders and has
     * state (a field-less class is a stub, e.g. for Burp Community).
     */
    private fun montoyaImpl(montoya: String, extra: (ClassNode) -> Boolean = { true }): ClassNode =
        one(
            "implementation of $montoya",
            ix.directImplementors(montoya).filter { c ->
                c.access and Opcodes.ACC_INTERFACE == 0 &&
                    ix.instanceFields(c).isNotEmpty() &&
                    ix.instanceFields(c).none { it.desc == "L$montoya;" } &&
                    !ix.isSubtype(c.name, wrapperRef.first.name) &&
                    extra(c)
            },
        ) {
            it.name
        }

    // ---- crawl and Dashboard tasks
    // ---------------------------------------------------------------

    private val crawlImpl by lazy { montoyaImpl("burp/api/montoya/scanner/Crawl") }

    /** The crawl's field typed as a Burp interface: the scanner task. */
    private val crawlTaskField: FieldNode by lazy {
        one(
            "interface-typed field of ${crawlImpl.name}",
            ix.instanceFields(crawlImpl).filter { f ->
                objectType(f.desc)?.let { it.startsWith("burp/") && ix.isInterface(it) } == true
            },
        ) {
            it.name
        }
    }

    private val taskIface by lazy { objectType(crawlTaskField.desc)!! }

    private val crawlDelete: MethodNode by lazy {
        ix.method(crawlImpl, "delete", "()V") ?: miss("${crawlImpl.name} has no delete()")
    }

    private val crawlTaskId: MethodInsnNode by lazy {
        one(
            "task ()I in ${crawlImpl.name}.delete",
            ix.invokes(crawlDelete).filter { it.owner == taskIface && it.desc == "()I" },
        ) {
            it.name
        }
    }

    /** The crawl's other field read in delete(): the Dashboard. */
    private val dashboardField: FieldNode by lazy {
        val name =
            one(
                "non-task field read in ${crawlImpl.name}.delete",
                ix.fieldReads(crawlDelete)
                    .filter { it.owner == crawlImpl.name && it.name != crawlTaskField.name }
                    .map { it.name }
                    .distinct(),
            ) {
                it
            }
        crawlImpl.fields.first { it.name == name }
    }

    private val dashboardPanel: MethodInsnNode by lazy {
        val dash = objectType(dashboardField.desc)
        one(
            "Dashboard call in ${crawlImpl.name}.delete",
            ix.invokes(crawlDelete).filter { it.owner == dash && returnType(it.desc) != null },
        ) {
            it.name
        }
    }

    private val panelDeleteTask: MethodInsnNode by lazy {
        val panel = returnType(dashboardPanel.desc)
        one(
            "(I)V on $panel in ${crawlImpl.name}.delete",
            ix.invokes(crawlDelete).filter { it.owner == panel && it.desc == "(I)V" },
        ) {
            it.name
        }
    }

    /**
     * The task calls a Burp agentic tool's controller makes: `()Z` checks, then the `()V` action.
     */
    private class Steps(
        val ended: MethodInsnNode,
        val paused: MethodInsnNode,
        val action: MethodInsnNode,
    )

    /**
     * The controller the tool annotated with McpBurpTool.[constant] calls with a task id, and the
     * method it calls that passes [accept] (a tool may also call a preview method).
     */
    private fun controllerMethod(
        constant: String,
        accept: (ClassNode, MethodNode) -> Boolean = { _, _ -> true },
    ): Pair<ClassNode, MethodNode> {
        val tool =
            one(
                "class annotated McpBurpTool.$constant",
                ix.classes.values.filter { ix.annotatedWith(it, MCP_BURP_TOOL, constant) },
            ) {
                it.name
            }
        val fieldTypes = ix.instanceFields(tool).mapNotNull { objectType(it.desc) }.toSet()
        val calls =
            tool.methods
                .flatMap { ix.invokes(it) }
                .filter {
                    it.owner in fieldTypes &&
                        it.desc.startsWith("(I)") &&
                        it.owner.startsWith("burp/")
                }
                .distinctBy { it.owner + it.name + it.desc }
        val controller =
            ix.cls(
                one("controller called by ${tool.name}", calls.map { it.owner }.distinct()) { it },
            )!!
        return controller to
            one(
                "(I) call on ${controller.name} from ${tool.name}",
                calls
                    .mapNotNull { ix.method(controller, it.name, it.desc) }
                    .filter { accept(controller, it) },
            ) {
                "${controller.name}.${it.name}${it.desc}"
            }
    }

    private fun steps(constant: String): Steps {
        val (_, m) =
            controllerMethod(constant) { _, m ->
                ix.invokes(m).any { it.owner == taskIface && it.desc == "()V" }
            }
        val calls = ix.invokes(m).filter { it.owner == taskIface }
        val checks = calls.filter { it.desc == "()Z" }
        val action =
            one(
                "task ()V in McpBurpTool.$constant's controller",
                calls.filter { it.desc == "()V" },
            ) {
                it.name
            }
        if (checks.size != 2) {
            throw NoMatch(
                Outcome.Ambiguous(
                    checks.map { "${it.name}()Z" }.ifEmpty { listOf("no ()Z checks") },
                ),
            )
        }
        return Steps(checks[0], checks[1], action)
    }

    private val pauseSteps by lazy { steps("PAUSE_SCAN_TASK") }

    private val resumeSteps by lazy {
        steps("RESUME_SCAN_TASK").also {
            if (
                it.ended.name != pauseSteps.ended.name || it.paused.name != pauseSteps.paused.name
            ) {
                throw NoMatch(
                    Outcome.Ambiguous(
                        listOf(
                            "pause checks ${pauseSteps.ended.name}/${pauseSteps.paused.name}",
                            "resume checks ${it.ended.name}/${it.paused.name}",
                        ),
                    ),
                )
            }
        }
    }

    /** The controller's only field: the task engine. */
    private val engineIface: String by lazy {
        val (controller, _) = controllerMethod("CANCEL_SCAN_TASK")
        objectType(
            one("field of ${controller.name}", ix.instanceFields(controller)) { it.name }.desc,
        )!!
    }

    /**
     * The task `()V` that sets the flag `task.cancelled` reads (the Dashboard's cancel: the task
     * stays listed as cancelled; Burp's engine `(I)V` would drop it instead).
     */
    private val taskCancel: Anchor by lazy {
        val (impl, flag) = taskImplAndFlag
        val name =
            one(
                "task ()V setting ${impl.name}.$flag",
                ifaceMethods(taskIface, "()V").filter { n ->
                    val m = ix.method(impl, n, "()V") ?: return@filter false
                    val insns = code(m)
                    insns.indices.any { i ->
                        (insns[i] as? FieldInsnNode)?.let {
                            it.opcode == Opcodes.GETFIELD && it.name == flag
                        } == true &&
                            insns.drop(i + 1).take(3).any {
                                (it as? MethodInsnNode)?.let { c ->
                                    c.owner == ATOMIC_BOOLEAN && c.name == "set"
                                } == true
                            }
                    }
                },
            ) {
                it
            }
        methodAnchor(taskIface, name, "()V")
    }

    /** Implementations of the task interface whose `ended` reads an AtomicBoolean. */
    private val taskImplAndFlag: Pair<ClassNode, String> by lazy {
        val ended = pauseSteps.ended
        one(
            "task implementation reading an AtomicBoolean in ${ended.name}()Z",
            ix.implementors(taskIface).mapNotNull { c ->
                val m = ix.method(c, ended.name, "()Z") ?: return@mapNotNull null
                if (ix.invokes(m).none { it.owner == ATOMIC_BOOLEAN && it.name == "get" })
                    return@mapNotNull null
                val flag =
                    ix.fieldReads(m)
                        .filter { it.desc == "L$ATOMIC_BOOLEAN;" }
                        .map { it.name }
                        .distinct()
                        .singleOrNull() ?: return@mapNotNull null
                c to flag
            },
        ) {
            it.first.name
        }
    }

    private val taskCancelled: Anchor by lazy {
        val (impl, flag) = taskImplAndFlag
        val name =
            one(
                "task ()Z returning ${impl.name}.$flag.get()",
                ifaceMethods(taskIface, "()Z")
                    .filter { it != pauseSteps.ended.name }
                    .filter { n ->
                        val code = ix.method(impl, n, "()Z")?.let(::code) ?: return@filter false
                        code.size == 4 &&
                            (code[1] as? FieldInsnNode)?.name == flag &&
                            (code[2] as? MethodInsnNode)?.let {
                                it.owner == ATOMIC_BOOLEAN && it.name == "get"
                            } == true
                    },
            ) {
                it
            }
        methodAnchor(taskIface, name, "()Z")
    }

    private val taskCaption: Anchor by lazy {
        val (impl, _) = taskImplAndFlag
        val name =
            one(
                "task ()String formatting the task id",
                ifaceMethods(taskIface, STRING_GETTER).filter { n ->
                    val m = ix.method(impl, n, STRING_GETTER) ?: return@filter false
                    ix.invokes(m).any { it.name == crawlTaskId.name && it.desc == "()I" } &&
                        m.instructions.any {
                            it is InvokeDynamicInsnNode && it.name == "makeConcatWithConstants"
                        }
                },
            ) {
                it
            }
        methodAnchor(taskIface, name, STRING_GETTER)
    }

    /** The task's type getter and the type's id, compared by the type's default `(Self)Z`. */
    private val taskType: Pair<MethodInsnNode, MethodInsnNode> by lazy {
        val iface = ix.cls(taskIface)!!
        val (getter, compare) =
            one(
                "task method returning an interface with a default (Self)Z",
                iface.methods.mapNotNull { m ->
                    val t = returnType(m.desc) ?: return@mapNotNull null
                    if (
                        !t.startsWith("burp/") ||
                            !ix.isInterface(t) ||
                            Type.getArgumentTypes(m.desc).isNotEmpty()
                    ) {
                        return@mapNotNull null
                    }
                    val cmp =
                        ix.cls(t)!!.methods.firstOrNull {
                            it.desc == "(L$t;)Z" && it.access and Opcodes.ACC_ABSTRACT == 0
                        } ?: return@mapNotNull null
                    MethodInsnNode(Opcodes.INVOKEINTERFACE, taskIface, m.name, m.desc, true) to
                        (t to cmp)
                },
            ) {
                it.first.name
            }
        val (t, cmp) = compare
        val id =
            one(
                "()String compared in $t.${cmp.name}",
                ix.invokes(cmp)
                    .filter { it.owner == t && it.desc == STRING_GETTER }
                    .distinctBy { it.name },
            ) {
                it.name
            }
        getter to id
    }

    private val scannerImpl by lazy {
        montoyaImpl(MONTOYA_SCANNER) { c ->
            ix.instanceFields(c).any { it.desc == "Lburp/api/montoya/scanner/bchecks/BChecks;" }
        }
    }

    private val scannerDashboard: Pair<ClassNode, FieldNode> by lazy {
        scannerImpl to
            one(
                "${scannerImpl.name} field typed ${dashboardField.desc}",
                ix.instanceFields(scannerImpl).filter { it.desc == dashboardField.desc },
            ) {
                it.name
            }
    }

    private val dashboardEngine: Pair<ClassNode, FieldNode> by lazy {
        val dash = ix.cls(objectType(dashboardField.desc)!!)!!
        dash to
            one(
                "${dash.name} field typed $engineIface",
                ix.instanceFields(dash).filter { it.desc == "L$engineIface;" },
            ) {
                it.name
            }
    }

    // ---- cookie jar
    // ------------------------------------------------------------------------------

    private val cookieJarStore: Pair<ClassNode, FieldNode> by lazy {
        val impl = montoyaImpl("burp/api/montoya/http/sessions/CookieJar")
        impl to one("field of ${impl.name}", ix.instanceFields(impl)) { it.name }
    }

    private val cookieJarMap: Pair<ClassNode, FieldNode> by lazy {
        val store = ix.cls(objectType(cookieJarStore.second.desc)!!)!!
        store to
            one(
                "Map field of ${store.name}",
                ix.instanceFields(store).filter { it.desc == "Ljava/util/Map;" },
            ) {
                it.name
            }
    }

    private val montoyaCookie by lazy { montoyaImpl("burp/api/montoya/http/message/Cookie") }

    private val cookieIface: String by lazy {
        objectType(
            one(
                    "interface field of ${montoyaCookie.name}",
                    ix.instanceFields(montoyaCookie).filter { f ->
                        objectType(f.desc)?.let(ix::isInterface) == true
                    },
                ) {
                    it.name
                }
                .desc,
        )!!
    }

    private fun cookieGetter(montoyaMethod: String): MethodInsnNode {
        val m =
            montoyaCookie.methods.firstOrNull {
                it.name == montoyaMethod && Type.getArgumentTypes(it.desc).isEmpty()
            } ?: miss("${montoyaCookie.name} has no $montoyaMethod()")
        return ix.invokes(m).firstOrNull { it.owner == cookieIface }
            ?: miss("$montoyaMethod() calls nothing on $cookieIface")
    }

    /** Set-Cookie attribute hash -> the `(Z)V` setter Burp calls for it. */
    private val cookieSetters: Map<Int, MethodInsnNode> by lazy {
        val (_, m) =
            one(
                "method switching on \"secure\" and \"httponly\" hash codes",
                ix.classes.values
                    .flatMap { c -> c.methods.map { c to it } }
                    .filter { (_, m) ->
                        m.instructions.any { i ->
                            i is LookupSwitchInsnNode &&
                                SECURE_HASH in i.keys &&
                                HTTP_ONLY_HASH in i.keys
                        }
                    },
            ) {
                "${it.first.name}.${it.second.name}"
            }
        val lookup =
            m.instructions.filterIsInstance<LookupSwitchInsnNode>().first { SECURE_HASH in it.keys }
        val table =
            m.instructions.filterIsInstance<TableSwitchInsnNode>().firstOrNull()
                ?: miss("no second switch after the attribute hash switch")
        listOf(SECURE_HASH, HTTP_ONLY_HASH).associateWith { hash ->
            val case =
                caseConstant(lookup.labels[lookup.keys.indexOf(hash)])
                    ?: miss("no case number stored for attribute hash $hash")
            val label =
                table.labels.getOrNull(case - table.min)
                    ?: miss("no branch $case in the second switch")
            nextInsns(label).filterIsInstance<MethodInsnNode>().firstOrNull { it.desc == "(Z)V" }
                ?: miss("no (Z)V setter in branch $case")
        }
    }

    /** Cookie classes implementing both the cookie interface and the setters' interface. */
    private val cookieClasses: List<ClassNode> by lazy {
        val setterOwner = cookieSetters.getValue(SECURE_HASH).owner
        ix.implementors(cookieIface)
            .filter { ix.isSubtype(it.name, setterOwner) }
            .ifEmpty {
                miss("no class implements $cookieIface and $setterOwner")
            }
    }

    /** The setters' interface method (every cookie class implements it). */
    private fun cookieSetter(hash: Int): Anchor = method(cookieSetters.getValue(hash))

    /**
     * The cookie-interface `()Z` each cookie class whose setter stores a field implements as a read
     * of that field; every such class must agree.
     */
    private fun cookieFlag(hash: Int): Anchor {
        val s = cookieSetters.getValue(hash)
        val names = cookieClasses.mapNotNull { c ->
            val setter = ix.method(c, s.name, s.desc) ?: return@mapNotNull null
            val written =
                setter.instructions.filterIsInstance<FieldInsnNode>().singleOrNull {
                    it.opcode == Opcodes.PUTFIELD
                } ?: return@mapNotNull null
            one(
                "$cookieIface ()Z of ${c.name} returning ${written.name}",
                ifaceMethods(cookieIface, "()Z").filter { n ->
                    val code = ix.method(c, n, "()Z")?.let(::code) ?: return@filter false
                    code.size == 3 && (code[1] as? FieldInsnNode)?.name == written.name
                },
            ) {
                it
            }
        }
        val name = one("one getter for every cookie class", names.distinct()) { it }
        return methodAnchor(cookieIface, name, "()Z")
    }

    // ---- BChecks and extensions
    // ------------------------------------------------------------------

    private val bchecksRegistry: Pair<ClassNode, FieldNode> by lazy {
        val impl = montoyaImpl("burp/api/montoya/scanner/bchecks/BChecks")
        impl to one("field of ${impl.name}", ix.instanceFields(impl)) { it.name }
    }

    private val registryImpl: ClassNode by lazy {
        val iface = objectType(bchecksRegistry.second.desc)!!
        val impls = ix.implementors(iface)
        val most =
            impls.maxOfOrNull { ix.instanceFields(it).size } ?: miss("no implementation of $iface")
        one(
            "implementation of $iface with the most fields",
            impls.filter { ix.instanceFields(it).size == most },
        ) {
            it.name
        }
    }

    private val registryImporter: Pair<ClassNode, FieldNode> by lazy {
        val reads =
            registryImpl.methods
                .filter { it.desc.startsWith("(Ljava/lang/String;Z)L") }
                .flatMap { ix.fieldReads(it) }
                .filter { it.owner == registryImpl.name }
                .map { it.name }
                .distinct()
        val name =
            one("field read in ${registryImpl.name}'s (String, boolean) import", reads) { it }
        registryImpl to registryImpl.fields.first { it.name == name }
    }

    private fun declares(type: String, desc: String): Boolean =
        ix.cls(type)?.methods?.any { it.desc == desc } == true

    private val importerStore: Pair<ClassNode, FieldNode> by lazy {
        val iface = objectType(registryImporter.second.desc)!!
        one(
            "implementation of $iface with an ObservableList store",
            ix.implementors(iface).mapNotNull { c ->
                ix.instanceFields(c)
                    .singleOrNull { f ->
                        objectType(f.desc)?.let { declares(it, OBSERVABLE_LIST) } == true
                    }
                    ?.let { c to it }
            },
        ) {
            it.first.name
        }
    }

    private val bcheckStoreIface by lazy { objectType(importerStore.second.desc)!! }

    private val bcheckStoreImpl: ClassNode by lazy {
        one("implementation of $bcheckStoreIface", ix.implementors(bcheckStoreIface)) { it.name }
    }

    private val bcheckStoreDelete: Anchor by lazy {
        val m =
            one(
                "$bcheckStoreIface (Collection)V creating lambda\$remove\$0",
                ifaceMethods(bcheckStoreIface, "(Ljava/util/Collection;)V").filter { n ->
                    val impl =
                        ix.method(bcheckStoreImpl, n, "(Ljava/util/Collection;)V")
                            ?: return@filter false
                    ix.bootstrapTargets(impl).any { it.name == "lambda\$remove\$0" }
                },
            ) {
                it
            }
        methodAnchor(bcheckStoreIface, m, "(Ljava/util/Collection;)V")
    }

    private fun lambdaCall(c: ClassNode, lambda: String, desc: String): MethodInsnNode {
        val m = c.methods.firstOrNull { it.name == lambda } ?: miss("${c.name} has no $lambda")
        return one(
            "$desc call in ${c.name}.$lambda",
            ix.invokes(m).filter { it.desc == desc && it.owner.startsWith("burp/") },
        ) {
            it.name
        }
    }

    private val bcheckId by lazy { lambdaCall(bcheckStoreImpl, "lambda\$script\$0", "()I") }
    private val bcheckName by lazy {
        lambdaCall(bcheckStoreImpl, "lambda\$scriptByName\$0", STRING_GETTER)
    }
    private val bcheckModel by lazy { bcheckId.owner }

    /**
     * Burp's LIST_BCHECKS service: the model getters passed to the record it lists (script,
     * loaded).
     */
    private val bcheckListing: Pair<MethodInsnNode, MethodInsnNode> by lazy {
        val tool =
            one(
                "class annotated McpBurpTool.LIST_BCHECKS",
                ix.classes.values.filter { ix.annotatedWith(it, MCP_BURP_TOOL, "LIST_BCHECKS") },
            ) {
                it.name
            }
        val service =
            one(
                "interface field of ${tool.name}",
                ix.instanceFields(tool).mapNotNull { objectType(it.desc) }.filter(ix::isInterface),
            ) {
                it
            }
        val impl = one("implementation of $service", ix.implementors(service)) { it.name }
        val isModel = { owner: String -> ix.isSubtype(bcheckModel, owner) }
        val calls =
            one(
                "${impl.name} ()List building a record from the BCheck model",
                impl.methods
                    .filter { it.desc == "()Ljava/util/List;" }
                    .mapNotNull { m ->
                        val insns = m.instructions.toArray()
                        val start = insns.indexOfFirst {
                            it is TypeInsnNode &&
                                it.opcode == Opcodes.NEW &&
                                ix.cls(it.desc)?.superName == "java/lang/Record"
                        }
                        if (start < 0) return@mapNotNull null
                        val record = (insns[start] as TypeInsnNode).desc
                        val end =
                            (start until insns.size).firstOrNull { i ->
                                (insns[i] as? MethodInsnNode)?.let {
                                    it.owner == record && it.name == "<init>"
                                } == true
                            } ?: return@mapNotNull null
                        (start until end)
                            .mapNotNull { insns[it] as? MethodInsnNode }
                            .filter { isModel(it.owner) }
                            .takeIf { it.isNotEmpty() }
                    },
            ) {
                it.joinToString { c -> c.name }
            }
        val strings = calls.filter { it.desc == STRING_GETTER }
        if (strings.size < 2 || strings[0].name != bcheckName.name) {
            throw NoMatch(Outcome.Ambiguous(strings.map { it.name }))
        }
        strings[1] to
            one("()Z in the BCheck listing record", calls.filter { it.desc == "()Z" }) { it.name }
    }

    /** Classes with a field of the enum that has `JAVA_LOCAL_JAR` (the extension type). */
    private val withExtensionType: Set<String> by lazy {
        ix.classes.values
            .filter { c ->
                ix.instanceFields(c).any { f ->
                    objectType(f.desc)?.let { ix.enumHas(it, "JAVA_LOCAL_JAR") } == true
                }
            }
            .map { it.name }
            .toSet()
    }

    /** The class the extension manager keeps a List of. */
    private val extensionClass: String by lazy {
        val holder = ix.cls(objectType(registryExtensions.second.desc)!!)!!
        one(
            "List<extension> field of ${holder.name}",
            ix.instanceFields(holder)
                .mapNotNull { listElement(it.signature) }
                .filter { it in withExtensionType }
                .distinct(),
        ) {
            it
        }
    }

    private val registryExtensions: Pair<ClassNode, FieldNode> by lazy {
        val withEnum = withExtensionType
        registryImpl to
            one(
                "${registryImpl.name} field whose class lists extensions",
                ix.instanceFields(registryImpl).filter { f ->
                    val t = objectType(f.desc)?.let(ix::cls) ?: return@filter false
                    ix.instanceFields(t).any { listElement(it.signature) in withEnum }
                },
            ) {
                it.name
            }
    }

    private val extensionsList: Anchor by lazy {
        val manager = objectType(registryExtensions.second.desc)!!
        val m =
            one(
                "$manager ()List<$extensionClass>",
                ix.cls(manager)!!.methods.filter {
                    it.desc == "()Ljava/util/List;" &&
                        listElement(it.signature?.removePrefix("()")) == extensionClass
                },
            ) {
                it.name
            }
        methodAnchor(manager, m.name, m.desc)
    }

    private val extensionNode by lazy { ix.cls(extensionClass)!! }

    private val extensionType: Anchor by lazy {
        val m =
            one(
                "$extensionClass method returning the JAVA_LOCAL_JAR enum",
                extensionNode.methods.filter { m ->
                    Type.getArgumentTypes(m.desc).isEmpty() &&
                        returnType(m.desc)?.let { ix.enumHas(it, "JAVA_LOCAL_JAR") } == true
                },
            ) {
                it.name
            }
        methodAnchor(extensionClass, m.name, m.desc)
    }

    /** The String field the widest constructor stores its first String parameter in: the file. */
    private val extensionFile: Pair<ClassNode, FieldNode> by lazy {
        val ctor =
            extensionNode.methods
                .filter { it.name == "<init>" }
                .maxByOrNull { Type.getArgumentTypes(it.desc).size }
                ?: miss("$extensionClass has no constructor")
        val args = Type.getArgumentTypes(ctor.desc)
        val first =
            args.indexOfFirst { it.descriptor == "Ljava/lang/String;" }.takeIf { it >= 0 }
                ?: miss("no String parameter")
        val slot = 1 + args.take(first).sumOf { it.size }
        val insns = code(ctor)
        val name =
            one(
                "String field set from constructor parameter ${first + 1}",
                insns.indices
                    .mapNotNull { i ->
                        val load = insns[i] as? VarInsnNode ?: return@mapNotNull null
                        val put = insns.getOrNull(i + 1) as? FieldInsnNode ?: return@mapNotNull null
                        if (
                            load.opcode == Opcodes.ALOAD &&
                                load.`var` == slot &&
                                put.opcode == Opcodes.PUTFIELD &&
                                put.desc == "Ljava/lang/String;"
                        )
                            put.name
                        else null
                    }
                    .distinct(),
            ) {
                it
            }
        extensionNode to extensionNode.fields.first { it.name == name }
    }

    /** `()String` choosing between two String fields on a `()Z` of its own: the display name. */
    private val extensionName: Anchor by lazy {
        val m =
            one(
                "$extensionClass ()String picking one of two String fields",
                extensionNode.methods.filter { m ->
                    if (m.desc != STRING_GETTER) return@filter false
                    val calls = ix.invokes(m)
                    val reads =
                        ix.fieldReads(m)
                            .filter { it.desc == "Ljava/lang/String;" }
                            .map { it.name }
                            .distinct()
                    calls.size == 1 &&
                        calls[0].owner == extensionClass &&
                        calls[0].desc == "()Z" &&
                        reads.size == 2
                },
            ) {
                it.name
            }
        methodAnchor(extensionClass, m.name, m.desc)
    }

    /** `()Z` getter of the flag set to `x != null` next to the field holding x: loaded. */
    private val extensionLoaded: Anchor by lazy {
        val flags =
            extensionNode.methods
                .filter { m ->
                    Type.getArgumentTypes(m.desc).let {
                        it.size == 1 && it[0].sort == Type.OBJECT
                    } && m.desc.endsWith(")V")
                }
                .mapNotNull { m ->
                    val puts =
                        m.instructions.filterIsInstance<FieldInsnNode>().filter {
                            it.opcode == Opcodes.PUTFIELD
                        }
                    val param = Type.getArgumentTypes(m.desc)[0].descriptor
                    val flag = puts.singleOrNull { it.desc == "Z" } ?: return@mapNotNull null
                    if (puts.none { it.desc == param }) return@mapNotNull null
                    if (
                        m.instructions.none {
                            it.opcode == Opcodes.IFNULL || it.opcode == Opcodes.IFNONNULL
                        }
                    )
                        return@mapNotNull null
                    flag.name
                }
                .distinct()
        val flag = one("$extensionClass flag set from a null check", flags) { it }
        val m =
            one(
                "$extensionClass ()Z returning $flag",
                extensionNode.methods.filter { m ->
                    m.desc == "()Z" &&
                        code(m).let { it.size == 3 && (it[1] as? FieldInsnNode)?.name == flag }
                },
            ) {
                it.name
            }
        methodAnchor(extensionClass, m.name, m.desc)
    }

    // ---- Bambdas
    // ---------------------------------------------------------------------------------

    private val bambdaStore: Pair<ClassNode, FieldNode> by lazy {
        val impl = montoyaImpl("burp/api/montoya/bambda/Bambda")
        impl to
            one(
                "${impl.name} field with an ObservableList",
                ix.instanceFields(impl).filter { f ->
                    objectType(f.desc)?.let { declares(it, OBSERVABLE_LIST) } == true
                },
            ) {
                it.name
            }
    }

    private val bambdaStoreIface by lazy { objectType(bambdaStore.second.desc)!! }

    private val bambdaStoreDelete: Anchor by lazy {
        fun declaresNamed(type: String, name: String) =
            (listOf(type) + ix.superInterfaces(type)).any { t ->
                ix.cls(t)?.methods?.any { it.name == name } == true
            }
        val m =
            one(
                "$bambdaStoreIface (model)V, model declaring id() and source()",
                ix.cls(bambdaStoreIface)!!.methods.filter { m ->
                    val args = Type.getArgumentTypes(m.desc)
                    m.desc.endsWith(")V") &&
                        args.size == 1 &&
                        args[0].sort == Type.OBJECT &&
                        args[0].internalName.let {
                            declaresNamed(it, "id") && declaresNamed(it, "source")
                        }
                },
            ) {
                it.name + it.desc
            }
        methodAnchor(bambdaStoreIface, m.name, m.desc)
    }

    // ---- Proxy history
    // ---------------------------------------------------------------------------

    private val proxyImpl by lazy { montoyaImpl("burp/api/montoya/proxy/Proxy") }

    private val proxyHistory: MethodNode by lazy {
        ix.method(proxyImpl, "history", "()Ljava/util/List;")
            ?: miss("${proxyImpl.name} has no history()")
    }

    private val historySource: Pair<ClassNode, FieldNode> by lazy {
        val read =
            ix.fieldReads(proxyHistory).firstOrNull { it.owner == proxyImpl.name }
                ?: miss("history() reads no field")
        proxyImpl to proxyImpl.fields.first { it.name == read.name }
    }

    private class HistoryChain(
        val tool: Pair<ClassNode, FieldNode>,
        val model: MethodInsnNode,
        val list: MethodInsnNode,
        val snapshot: MethodInsnNode,
    )

    private val historyChain: HistoryChain by lazy {
        val srcIface = objectType(historySource.second.desc)!!
        val srcCall =
            ix.invokes(proxyHistory).firstOrNull {
                it.owner == srcIface && it.desc == "()Ljava/util/List;"
            } ?: miss("history() calls no ()List on $srcIface")
        val impl = one("implementation of $srcIface", ix.implementors(srcIface)) { it.name }
        val m =
            ix.method(impl, srcCall.name, srcCall.desc)
                ?: miss("${impl.name} has no ${srcCall.name}")
        val read =
            ix.fieldReads(m).firstOrNull { it.owner == impl.name }
                ?: miss("${impl.name}.${m.name} reads no field")
        val calls = ix.invokes(m)
        if (calls.size < 3) miss("${impl.name}.${m.name} makes ${calls.size} calls, expected 3")
        val (model, list, snapshot) = calls
        val listType = returnType(list.desc) ?: miss("${list.name} returns no object")
        if (!ix.isSubtype(listType, "javafx/collections/ObservableList"))
            miss("$listType is not an ObservableList")
        HistoryChain(impl to impl.fields.first { it.name == read.name }, model, list, snapshot)
    }

    private val historyEntryRow: Pair<ClassNode, FieldNode> by lazy {
        val snap = historyChain.snapshot
        val listCls = ix.cls(snap.owner)!!
        val m =
            ix.method(listCls, snap.name, snap.desc) ?: miss("${snap.owner} has no ${snap.name}")
        val insns = code(m)
        val newIdx = insns.indexOfFirst {
            it is TypeInsnNode && it.opcode == Opcodes.NEW && it.desc.startsWith("burp/")
        }
        if (newIdx < 0) miss("${snap.owner}.${snap.name} creates no Burp object")
        val row = ix.cls((insns[newIdx] as TypeInsnNode).desc)!!
        val element =
            insns
                .take(newIdx)
                .filterIsInstance<TypeInsnNode>()
                .lastOrNull { it.opcode == Opcodes.CHECKCAST }
                ?.desc ?: miss("no element cast before new ${row.name}")
        row to
            one(
                "${row.name} field typed $element",
                ix.instanceFields(row).filter { it.desc == "L$element;" },
            ) {
                it.name
            }
    }

    private val historyItemEntry: Pair<ClassNode, FieldNode> by lazy {
        val rowIfaces = ix.superInterfaces(historyEntryRow.first.name)
        val item =
            one(
                "ProxyHttpRequestResponse created by ${proxyImpl.name}",
                proxyImpl.methods
                    .flatMap { code(it) }
                    .filterIsInstance<TypeInsnNode>()
                    .filter {
                        it.opcode == Opcodes.NEW &&
                            ix.isSubtype(it.desc, "burp/api/montoya/proxy/ProxyHttpRequestResponse")
                    }
                    .map { it.desc }
                    .distinct(),
            ) {
                it
            }
        val c = ix.cls(item)!!
        c to
            one(
                "$item field typed as a history entry",
                ix.instanceFields(c).filter { objectType(it.desc) in rowIfaces },
            ) {
                it.name
            }
    }

    // ---- issues
    // ----------------------------------------------------------------------------------

    private fun lambdaNamed(name: String): MethodNode =
        one("method $name", ix.methodsNamed(name)) { it.first.name }.second

    private val issueDelete: MethodInsnNode by lazy {
        one(
            "(Collection)V in lambda\$deleteIssue\$0",
            ix.invokes(lambdaNamed("lambda\$deleteIssue\$0")).filter {
                it.desc == "(Ljava/util/Collection;)V"
            },
        ) {
            it.name
        }
    }

    private val issueStore by lazy { issueDelete.owner }

    private class Change(
        val read: MethodInsnNode,
        val write: MethodInsnNode,
        val updated: MethodInsnNode,
    )

    private fun change(lambda: String): Change {
        val calls = ix.invokes(lambdaNamed(lambda))
        return Change(
            one("()B in $lambda", calls.filter { it.desc == "()B" }) { it.name },
            one("(B)V in $lambda", calls.filter { it.desc == "(B)V" }) { it.name },
            one(
                "$issueStore (Collection)V in $lambda",
                calls.filter { it.owner == issueStore && it.desc == "(Ljava/util/Collection;)V" },
            ) {
                it.name
            },
        )
    }

    private val severityChange by lazy { change("lambda\$changeSeverity\$0") }
    private val confidenceChange by lazy {
        change("lambda\$changeConfidence\$0").also {
            if (it.updated.name != severityChange.updated.name) {
                throw NoMatch(
                    Outcome.Ambiguous(listOf(it.updated.name, severityChange.updated.name)),
                )
            }
        }
    }

    private val issueSerial: MethodInsnNode by lazy {
        one(
            "()J in lambda\$findIssue\$1",
            ix.invokes(lambdaNamed("lambda\$findIssue\$1")).filter { it.desc == "()J" },
        ) {
            it.name
        }
    }

    private val issueInner: Pair<ClassNode, FieldNode> by lazy {
        val c =
            one(
                "AuditIssue implementation that is burp/Proxyable",
                ix.directImplementors("burp/api/montoya/scanner/audit/issues/AuditIssue").filter {
                    PROXYABLE in it.interfaces
                },
            ) {
                it.name
            }
        c to
            one(
                "${c.name} field typed ${issueSerial.owner}",
                ix.instanceFields(c).filter { it.desc == "L${issueSerial.owner};" },
            ) {
                it.name
            }
    }

    private fun converter(montoyaEnum: String): Anchor {
        val desc = "(B)L$montoyaEnum;"
        val (c, m) =
            one(
                "static $desc",
                ix.classes.values.flatMap { c ->
                    c.methods
                        .filter { it.desc == desc && it.access and Opcodes.ACC_STATIC != 0 }
                        .map { c to it }
                },
            ) {
                "${it.first.name}.${it.second.name}"
            }
        return Anchor(dotted(c.name), m.name, desc = m.desc)
    }

    private val siteMapImpl: ClassNode by lazy {
        val impls =
            ix.directImplementors("burp/api/montoya/sitemap/SiteMap").filter { c ->
                c.access and Opcodes.ACC_INTERFACE == 0 &&
                    ix.instanceFields(c).none { it.desc == "Lburp/api/montoya/sitemap/SiteMap;" } &&
                    !ix.isSubtype(c.name, wrapperRef.first.name)
            }
        val most =
            impls.maxOfOrNull { ix.instanceFields(it).size } ?: miss("no SiteMap implementation")
        one(
            "SiteMap implementation with the most fields",
            impls.filter { ix.instanceFields(it).size == most },
        ) {
            it.name
        }
    }

    private val siteMapIssues: Pair<ClassNode, FieldNode> by lazy {
        siteMapImpl to
            one(
                "${siteMapImpl.name} field typed $issueStore",
                ix.instanceFields(siteMapImpl).filter { it.desc == "L$issueStore;" },
            ) {
                it.name
            }
    }

    // ---- site map
    // ----------------------------------------------------------------------------------

    /** SiteMap field -> the target's site map store field (an issue store with a Consumer walk). */
    private val siteMapTarget:
        Pair<Pair<ClassNode, FieldNode>, Pair<ClassNode, FieldNode>> by lazy {
        one(
            "SiteMap field whose implementation holds the site map store",
            ix.instanceFields(siteMapImpl).flatMap { f ->
                val t = objectType(f.desc) ?: return@flatMap emptyList()
                if (!t.startsWith("burp/")) return@flatMap emptyList()
                ix.implementors(t).flatMap { impl ->
                    ix.instanceFields(impl)
                        .filter { sf ->
                            val s = objectType(sf.desc) ?: return@filter false
                            ix.isInterface(s) &&
                                issueStore in ix.superInterfaces(s) &&
                                declares(s, "(Ljava/util/function/Consumer;)V")
                        }
                        .map { sf -> (siteMapImpl to f) to (impl to sf) }
                }
            },
        ) {
            "${it.first.second.name} -> ${it.second.first.name}.${it.second.second.name}"
        }
    }

    private val siteMapStore by lazy { objectType(siteMapTarget.second.second.desc)!! }

    private val siteMapHosts: Anchor by lazy {
        val (owner, m) =
            one(
                "()Collection among $siteMapStore's super-interfaces",
                ix.superInterfaces(siteMapStore).flatMap { i ->
                    ix.cls(i)
                        ?.methods
                        .orEmpty()
                        .filter { it.desc == "()Ljava/util/Collection;" }
                        .map { i to it }
                },
            ) {
                "${it.first}.${it.second.name}"
            }
        Anchor(dotted(owner), m.name, desc = m.desc)
    }

    private val siteMapStoreImpl by lazy {
        one("implementation of $siteMapStore", ix.implementors(siteMapStore)) { it.name }
    }

    /**
     * The store's `(entry)Z` that detaches the entry from its parent: `entry.(entry, listener)V`.
     */
    private val siteMapRemove: Anchor by lazy {
        val m =
            one(
                "$siteMapStore (entry)Z detaching the entry from its parent",
                ix.cls(siteMapStore)!!.methods.filter { m ->
                    val args = Type.getArgumentTypes(m.desc)
                    if (!m.desc.endsWith(")Z") || args.size != 1 || args[0].sort != Type.OBJECT)
                        return@filter false
                    val entry = args[0].internalName
                    val impl = ix.method(siteMapStoreImpl, m.name, m.desc) ?: return@filter false
                    ix.invokes(impl).any { c ->
                        c.owner == entry &&
                            c.desc.startsWith("(L$entry;L") &&
                            c.desc.endsWith(";)V") &&
                            Type.getArgumentTypes(c.desc).size == 2
                    }
                },
            ) {
                it.name
            }
        methodAnchor(siteMapStore, m.name, m.desc)
    }

    /**
     * The store's own `(Predicate)List` that does not list issues: it tests every site map node.
     */
    private val siteMapWalk: Anchor by lazy {
        val issue = issueSerial.owner
        val m =
            one(
                "$siteMapStore (Predicate)List of something other than $issue",
                ix.cls(siteMapStore)!!.methods.filter {
                    it.desc == "(Ljava/util/function/Predicate;)Ljava/util/List;" &&
                        listElement(it.signature?.substringAfter(")")).let { e ->
                            e != null && e != issue
                        }
                },
            ) {
                it.name
            }
        Anchor(dotted(siteMapStore), m.name, desc = m.desc)
    }

    private val siteMapEntry: String by lazy {
        val owner = siteMapRemove.owner.replace('.', '/')
        Type.getArgumentTypes(
                ix.method(ix.cls(owner)!!, siteMapRemove.name, siteMapRemove.desc!!)!!.desc,
            )[0]
            .internalName
    }

    /** The entry getter Montoya's SiteMapNode.url() turns into the URL with toString(). */
    private val siteMapEntryUrl: MethodInsnNode by lazy {
        val node = montoyaImpl("burp/api/montoya/sitemap/SiteMapNode")
        val url = ix.method(node, "url", STRING_GETTER) ?: miss("${node.name} has no url()")
        val calls = ix.invokes(url)
        val i = calls.indexOfFirst {
            it.owner == siteMapEntry &&
                Type.getArgumentTypes(it.desc).isEmpty() &&
                returnType(it.desc) != null
        }
        if (i < 0 || calls.getOrNull(i + 1)?.name != "toString")
            miss("${node.name}.url() is not $siteMapEntry.x().toString()")
        calls[i]
    }

    // ---- Organizer
    // -------------------------------------------------------------------------------

    private val organizerStore: Pair<ClassNode, FieldNode> by lazy {
        val impl = montoyaImpl("burp/api/montoya/organizer/Organizer")
        impl to
            one(
                "${impl.name} field typed as an interface with ()List",
                ix.instanceFields(impl).filter { f ->
                    objectType(f.desc)?.let {
                        ix.isInterface(it) && declares(it, "()Ljava/util/List;")
                    } == true
                },
            ) {
                it.name
            }
    }

    private val organizerStoreIface by lazy { objectType(organizerStore.second.desc)!! }

    private val organizerItem by lazy { montoyaImpl("burp/api/montoya/organizer/OrganizerItem") }

    /** The item interface the Montoya OrganizerItem's id() reads. */
    private val organizerItemIface: String by lazy { organizerItemId.owner }

    private val organizerStoreList: Anchor by lazy {
        val m =
            one(
                "$organizerStoreIface ()List<$organizerItemIface>",
                ix.cls(organizerStoreIface)!!.methods.filter {
                    it.desc == "()Ljava/util/List;" &&
                        listElement(it.signature?.removePrefix("()")) == organizerItemIface
                },
            ) {
                it.name
            }
        methodAnchor(organizerStoreIface, m.name, m.desc)
    }

    private val organizerItemId: MethodInsnNode by lazy {
        val m = ix.method(organizerItem, "id", "()I") ?: miss("${organizerItem.name} has no id()")
        one(
            "()I in ${organizerItem.name}.id",
            ix.invokes(m).filter { it.desc == "()I" && it.owner.startsWith("burp/") },
        ) {
            it.name
        }
    }

    /** Whether [c] has a method creating the lambda [lambda] (by its `lambda$<method>$N` name). */
    private fun createsLambda(c: ClassNode, lambda: String): MethodNode? =
        c.methods.singleOrNull { m ->
            ix.bootstrapTargets(m).any { it.owner == c.name && it.name == lambda }
        }

    /** The Organizer table model behind the store: removes entries and sets their status. */
    private val organizerModel: Pair<ClassNode, FieldNode> by lazy {
        one(
            "implementation of $organizerStoreIface holding the Organizer model",
            ix.implementors(organizerStoreIface).flatMap { c ->
                ix.instanceFields(c)
                    .filter { f ->
                        objectType(f.desc)?.let(ix::cls)?.let {
                            createsLambda(it, "lambda\$removeEntries\$0")
                        } != null
                    }
                    .map { c to it }
            },
        ) {
            "${it.first.name}.${it.second.name}"
        }
    }

    private fun organizerModelMethod(lambda: String): Anchor {
        val model = ix.cls(objectType(organizerModel.second.desc)!!)!!
        val m = createsLambda(model, lambda) ?: miss("no method of ${model.name} creates $lambda")
        return Anchor(dotted(model.name), m.name, desc = m.desc)
    }

    // ---- Repeater tabs
    // ---------------------------------------------------------------------------

    private val repeaterImpl by lazy { montoyaImpl("burp/api/montoya/repeater/Repeater") }

    private val repeaterSendLambda: MethodNode by lazy {
        repeaterImpl.methods.firstOrNull { it.name.startsWith("lambda\$sendToRepeater\$") }
            ?: miss("${repeaterImpl.name} has no lambda\$sendToRepeater\$N")
    }

    /** The field `sendToRepeater`'s lambda hands the request to: the Repeater tool. */
    private val repeaterTool: Pair<ClassNode, FieldNode> by lazy {
        val name =
            one(
                "field read in ${repeaterSendLambda.name}",
                ix.fieldReads(repeaterSendLambda)
                    .filter { it.owner == repeaterImpl.name }
                    .map { it.name }
                    .distinct(),
            ) {
                it
            }
        repeaterImpl to repeaterImpl.fields.first { it.name == name }
    }

    private val repeaterToolUi: Pair<ClassNode, FieldNode> by lazy {
        val iface = objectType(repeaterTool.second.desc)!!
        val impl = one("implementation of $iface", ix.implementors(iface)) { it.name }
        impl to
            one(
                "${impl.name} field typed as a Burp class",
                ix.instanceFields(impl).filter { f ->
                    objectType(f.desc)?.let { it.startsWith("burp/") && !ix.isInterface(it) } ==
                        true
                },
            ) {
                it.name
            }
    }

    /**
     * UI class field -> the manager whose `List<tab>` holds the tabs (tab: an interface with
     * `()Component`).
     */
    private val repeaterUiManager:
        Triple<ClassNode, FieldNode, Pair<ClassNode, FieldNode>> by lazy {
        val ui = ix.cls(objectType(repeaterToolUi.second.desc)!!)!!
        val (f, manager, list) =
            one(
                "${ui.name} field whose class keeps a List of tabs",
                ix.instanceFields(ui).flatMap { f ->
                    val m = objectType(f.desc)?.let(ix::cls) ?: return@flatMap emptyList()
                    ix.instanceFields(m)
                        .filter { lf ->
                            listElement(lf.signature)?.let { e ->
                                ix.isInterface(e) &&
                                    declaresInHierarchy(e, "()Ljava/awt/Component;")
                            } == true
                        }
                        .map { Triple(f, m, it) }
                },
            ) {
                "${it.first.name} -> ${it.second.name}.${it.third.name}"
            }
        Triple(ui, f, manager to list)
    }

    private val repeaterTab by lazy { listElement(repeaterUiManager.third.second.signature)!! }

    private fun declaresInHierarchy(type: String, desc: String): Boolean =
        (listOf(type) + ix.superInterfaces(type)).any { declares(it, desc) }

    /** The tab's `()String` its implementations return from toString(): the title. */
    private val repeaterTabTitle: Anchor by lazy {
        val names =
            ix.implementors(repeaterTab).mapNotNull { c ->
                val ts = ix.method(c, "toString", STRING_GETTER) ?: return@mapNotNull null
                ix.invokes(ts)
                    .singleOrNull {
                        it.desc == STRING_GETTER &&
                            ifaceMethods(repeaterTab, STRING_GETTER).contains(it.name)
                    }
                    ?.name
            }
        val name = one("$repeaterTab ()String returned by toString()", names.distinct()) { it }
        methodAnchor(repeaterTab, name, STRING_GETTER)
    }

    /**
     * The byte holder Montoya's request bytes become in `sendToRepeater` (`(ByteArray)L<holder>;`).
     */
    private val bytesHolder: String by lazy {
        val conv =
            one(
                "static (ByteArray) conversion in ${repeaterSendLambda.name}",
                ix.invokes(repeaterSendLambda).filter {
                    it.opcode == Opcodes.INVOKESTATIC &&
                        it.desc.startsWith("(Lburp/api/montoya/core/ByteArray;)L")
                },
            ) {
                it.name
            }
        returnType(conv.desc)!!
    }

    /** The holder's abstract `()[B` (it also has a default copying one). */
    private val bytesArray: Anchor by lazy {
        val m =
            one(
                "abstract ()[B on $bytesHolder",
                ix.cls(bytesHolder)!!.methods.filter {
                    it.desc == "()[B" && it.access and Opcodes.ACC_ABSTRACT != 0
                },
            ) {
                it.name
            }
        Anchor(dotted(bytesHolder), m.name, desc = m.desc)
    }

    /** Tab -> its current request (a message class) -> the message's bytes holder. */
    private val repeaterTabRequest: Pair<Anchor, Anchor> by lazy {
        val holderDesc = "()L$bytesHolder;"
        val (impl, m, msgGetter) =
            one(
                "$repeaterTab implementation method returning a message with $holderDesc",
                ix.implementors(repeaterTab).flatMap { c ->
                    c.methods
                        .filter {
                            it.access and Opcodes.ACC_STATIC == 0 &&
                                Type.getArgumentTypes(it.desc).isEmpty()
                        }
                        .mapNotNull { m ->
                            val msg = returnType(m.desc)?.let(ix::cls) ?: return@mapNotNull null
                            if (
                                msg.access and Opcodes.ACC_INTERFACE != 0 ||
                                    !msg.name.startsWith("burp/")
                            )
                                return@mapNotNull null
                            val getter =
                                msg.methods.singleOrNull {
                                    it.desc == holderDesc && it.access and Opcodes.ACC_STATIC == 0
                                } ?: return@mapNotNull null
                            Triple(c, m, msg.name to getter)
                        }
                },
            ) {
                "${it.first.name}.${it.second.name}"
            }
        methodAnchor(impl.name, m.name, m.desc) to
            Anchor(dotted(msgGetter.first), msgGetter.second.name, desc = msgGetter.second.desc)
    }

    // ---- helpers
    // ---------------------------------------------------------------------------------

    private fun field(p: Pair<ClassNode, FieldNode>): Anchor =
        Anchor(dotted(p.first.name), p.second.name, type = Type.getType(p.second.desc).className)

    private fun method(call: MethodInsnNode): Anchor =
        methodAnchor(call.owner, call.name, call.desc)

    private fun methodAnchor(owner: String, name: String, desc: String): Anchor {
        val declaring =
            ix.declaringOwner(owner, name, desc) ?: miss("$owner does not declare $name$desc")
        return Anchor(dotted(declaring), name, desc = desc)
    }

    /** The only method of [owner] (declared there) with [desc]. */
    private fun declared(owner: String, desc: String): Anchor {
        val m =
            one("$owner $desc", ix.cls(owner)?.methods.orEmpty().filter { it.desc == desc }) {
                it.name
            }
        return Anchor(dotted(owner), m.name, desc = desc)
    }

    /**
     * Names of the abstract methods of interface [iface] (and its super-interfaces) with [desc].
     */
    private fun ifaceMethods(iface: String, desc: String): List<String> =
        (listOf(iface) + ix.superInterfaces(iface))
            .flatMap { ix.cls(it)?.methods.orEmpty() }
            .filter { it.desc == desc && it.access and Opcodes.ACC_STATIC == 0 }
            .map { it.name }
            .distinct()

    private fun code(m: MethodNode): List<AbstractInsnNode> = m.instructions.filter { it.isCode() }

    /** Code instructions from [label] on, up to the next return or jump. */
    private fun nextInsns(label: AbstractInsnNode): List<AbstractInsnNode> {
        val out = ArrayList<AbstractInsnNode>()
        var i: AbstractInsnNode? = label.next
        while (i != null && out.size < 40) {
            if (i.isCode()) out += i
            if (i.opcode in Opcodes.IRETURN..Opcodes.RETURN || i.opcode == Opcodes.GOTO) break
            i = i.next
        }
        return out
    }

    /** The int a switch case stores (`iconst_N; istore`) after [label]. */
    private fun caseConstant(label: AbstractInsnNode): Int? {
        val insns = nextInsns(label)
        for (k in 0 until insns.size - 1) {
            val v =
                when (val i = insns[k]) {
                    is InsnNode ->
                        if (i.opcode in Opcodes.ICONST_M1..Opcodes.ICONST_5)
                            i.opcode - Opcodes.ICONST_0
                        else null
                    is IntInsnNode -> if (i.opcode == Opcodes.BIPUSH) i.operand else null
                    else -> null
                } ?: continue
            if (insns[k + 1].opcode == Opcodes.ISTORE) return v
        }
        return null
    }

    /** `burp/X` from a `Ljava/util/List<Lburp/X;>;` signature. */
    private fun listElement(signature: String?): String? = signature?.let {
        Regex("^Ljava/util/List<L([^;<>]+);>;$").find(it)?.groupValues?.get(1)
    }

    private fun miss(reason: String): Nothing = throw NoMatch(Outcome.Missing(reason))

    private fun <T> one(what: String, candidates: List<T>, label: (T) -> String): T =
        when (candidates.size) {
            1 -> candidates[0]
            0 -> miss("no $what")
            else -> throw NoMatch(Outcome.Ambiguous(candidates.map(label)))
        }

    companion object {
        private const val MONTOYA_SCANNER = "burp/api/montoya/scanner/Scanner"
        private const val MCP_BURP_TOOL = "burp/agentic/tool/McpBurpTool"
        private const val PROXYABLE = "burp/Proxyable"
        private const val ATOMIC_BOOLEAN = "java/util/concurrent/atomic/AtomicBoolean"
        private const val OBSERVABLE_LIST = "()Ljavafx/collections/ObservableList;"
        private const val STRING_GETTER = "()Ljava/lang/String;"
        private const val INVOKE_DESC =
            "(Ljava/lang/Object;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;"
        private const val SEVERITY = "burp/api/montoya/scanner/audit/issues/AuditIssueSeverity"
        private const val CONFIDENCE = "burp/api/montoya/scanner/audit/issues/AuditIssueConfidence"

        /**
         * `"secure".hashCode()` and `"httponly".hashCode()`, the Set-Cookie attribute switch keys.
         */
        val SECURE_HASH = "secure".hashCode()
        val HTTP_ONLY_HASH = "httponly".hashCode()
    }
}
