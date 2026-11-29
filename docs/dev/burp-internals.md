# Burp internals: what Montoya leaves out

Montoya has no API for much of what Burp's UI does: removing or editing a cookie, listing or deleting BChecks and Bambdas, deleting proxy history, pausing or cancelling Dashboard tasks, deleting or re-rating issues, deleting site map entries, Organizer status and delete, reading Repeater tabs, listing extensions, seeing that a crawl has ended. `bridge/internals/` does these through Burp's own objects by reflection.

Burp's classes are obfuscated and renamed in every build, and its string constants are encrypted. So every class member Raijin uses is an **anchor** (`AnchorKey`), and each supported build has a **name map** that says where each anchor is in that build:

- `src/main/resources/burp-internals/index.json`: the supported builds (`version`, Montoya `buildNumber()`, file).
- `src/main/resources/burp-internals/<build>.json`: each anchor (`owner`, `name`, and `type` for a field or `desc`, the JVM descriptor, for a method), plus the methods of the Montoya interfaces Raijin goes around (`montoya`), so the next scan can say when Montoya gains an API.

At runtime `BurpInternals` loads the map of the running build, resolves anchors lazily (checking the declared type or descriptor) and walks from Montoya's objects to Burp's (`unwrap`: reflective proxies, the `AtomicReference` holder Montoya services extend, `burp.Proxyable`, logging decorators). A build without a map makes every internals-backed action return `code` `not_supported` with the running build and the supported builds; a map that names a member the running Burp does not have gives `tool_failed` naming the anchor. Two features keep a fallback instead: `http_state.cookie_jar_delete` expires the cookie (`method: expired`), and a crawl ends `idle`. `burp.internals` lists the running build, whether it has a map, and each anchor `ok` or why not.

## Upgrading to a new Burp release
1. Install the new Burp.
2. `./gradlew burpInternalsScan` (or `-PburpJar=<path to burpsuite.jar>`). It indexes the jar with ASM (`src/burpInternals/`, never in the extension jar), reads the build from Burp's own Montoya `Version` (else pass `-PburpBuild=<buildNumber> -PburpVersion=<x.y.z>`; a Turbo script reads it: `turbo.Utils.getMontoyaApi().burpSuite().version().buildNumber()`), finds every anchor by its fingerprint and prints the diff against the newest older map (also `build/burp-internals/<build>-diff.md`): per anchor `same`, `renamed`, `new`, `missing: <reason>` or `ambiguous: <candidates>`, then `Montoya surface changes` (`+`/`-` per method; a `+` on an interface Raijin goes around may make an anchor unnecessary).
3. Exit 0: every anchor was found, the task wrote `<build>.json` and its `index.json` entry. Exit 1: it wrote `build/burp-internals/<build>.partial.json` and left the resources alone. For each `missing`/`ambiguous` row, decompile (below), find the member by hand, fix that rule in `Fingerprints.kt` so it finds it from what stays stable, and rerun.
4. `./gradlew build`, `raijin up --ui` on the new Burp, `run {"do":"burp.internals"}`: `supported: true` and every anchor `ok`.
5. Run the live smoke rows S2 and S9–S16 (`docs/dev/test/burp-ui-live-smoke.md`).
6. Commit the new map, `index.json` and any fingerprint change. Older maps stay, so older Burp builds keep working. `./gradlew burpInternalsScan -PburpInternalsCheck` must exit 0: the scan reproduces the committed map exactly.

## What fingerprints may rely on
Not Burp's names or strings. Stable roots: Montoya interface and method names, JDK types, `lambda$<original method>$N` names (`lambda$deleteIssue$0`), enum constant names (`burp.agentic.tool.McpBurpTool.PAUSE_SCAN_TASK` in Burp's agentic tool annotations, `JAVA_LOCAL_JAR`), `hashCode()` constants in string switches, generic signatures, and the shape of the code (which field a method reads, which call follows which).

## Reference: decompiling
`burp-ref/<version>/` holds the jar decompiled with jadx. It is PortSwigger's code: git-ignored, never committed.
```bash
JAVA_OPTS=-Xmx12g jadx -e --export-gradle-type simple-java -j 8 --show-bad-code \
  -d burp-ref/<version> "/Applications/Burp Suite.app/Contents/Resources/app/burpsuite.jar"
```
jadx skips some classes of the full jar (2026.11.3: the crawl and task classes, `Zpvs`, `Zt1t`, `Zz06`). Decompile those alone, or read their bytecode:
```bash
unzip -qo "/Applications/Burp Suite.app/Contents/Resources/app/burpsuite.jar" 'burp/*' -d /tmp/burpcls
jadx --show-bad-code -d /tmp/bx/out /tmp/burpcls/burp/Z_5.class
javap -p -c -cp /tmp/burpcls burp.Z_5
```
A live check without a build: run a Jython script through `turbo_run.start_async` that takes `turbo.Utils.getMontoyaApi()` and walks Burp's objects with `getDeclaredField`/`setAccessible`, writing what it finds to a file; delete the run afterwards.

## Anchors (Burp 2026.11.3, build 20261103000055239)
F = field `owner#name : type`, M = method `owner#name descriptor`. Rules are in `Fingerprints.kt`; in words:

| Anchor | 2026.11.3 | Rule |
|---|---|---|
| `montoya.proxy_target` | F `burp.Zo7d#ZX : java.lang.Object` | The `InvocationHandler` whose `invoke` checks `instanceof burp.Proxyable` and calls `Method.invoke` on its one `Object` field |
| `montoya.wrapper_ref` | F `burp.Zp_x#ZC : java.util.concurrent.atomic.AtomicReference` | Abstract class whose only instance field is an `AtomicReference`, above a Montoya `Scanner` implementation |
| `crawl.task` | F `burp.Z_5#Zs : burp.Zru` | Burp's Montoya `Crawl` (implements it, no `Crawl` field, has state): its field typed as a Burp interface (the task) |
| `task.ended` | M `burp.Zru#ZL ()Z` | Tool annotated `McpBurpTool.PAUSE_SCAN_TASK` → the `(I)` method it calls on its controller that calls a task `()V` → first task `()Z` there |
| `task.id` | M `burp.Zru#ZF ()I` | The task `()I` the crawl's `delete()` calls |
| `task.paused` | M `burp.Zru#ZO ()Z` | Second task `()Z` in the pause controller method (same in the resume one) |
| `task.pause` | M `burp.Zru#ZS ()V` | The task `()V` in the pause controller method |
| `task.resume` | M `burp.Zru#Zs ()V` | The task `()V` in the controller method `McpBurpTool.RESUME_SCAN_TASK`'s tool calls |
| `task.cancelled` | M `burp.Zru#Zd ()Z` | Task `()Z` whose implementation only returns the `AtomicBoolean` that `task.ended` reads |
| `task.caption` | M `burp.Zru#ZE ()Ljava/lang/String;` | Task `()String` whose implementation calls `task.id` and `makeConcatWithConstants` (`"<id>. ..."`) |
| `task.type` | M `burp.Zru#Zu ()Lburp/Z_3b;` | Task method returning an interface with a default `(Self)Z` |
| `task_type.id` | M `burp.Z_3b#ZI ()Ljava/lang/String;` | The `()String` that default method compares (`SCAN_CRAWL`, `LIVE_AUDIT`, ...) |
| `scanner.dashboard` | F `burp.Zi4t#ZH : burp.Zjq_` | Montoya `Scanner` implementation with a `BChecks` field: its field of the type the crawl's `delete()` reads |
| `dashboard.engine` | F `burp.Zjq_#ZA : burp.Zj_o` | Dashboard field typed as the controller's only field type (the task engine) |
| `engine.tasks` | M `burp.Zj_o#ZU ()Ljava/util/List;` | The engine's only `()List` |
| `task.cancel` | M `burp.Zru#Zg ()V` | Task `()V` whose implementation sets the `AtomicBoolean` that `task.cancelled` reads |
| `dashboard.panel` | M `burp.Zjq_#ZW ()Lburp/Zl2;` | In the crawl's `delete()`: the Dashboard call returning an object |
| `panel.delete_task` | M `burp.Zl2#Zd (I)V` | The `(I)V` called on that object |
| `cookiejar.store` | F `burp.Zfex#Zc : burp.Zjtt` | Burp's Montoya `CookieJar`: its only field |
| `cookiejar.map` | F `burp.Zjtt#Zu : java.util.Map` | The store's only `Map` field (domain → cookies) |
| `cookie.name` / `value` / `domain` / `path` / `expiry` | M `burp.Zi3f#ZBp`, `#ZBi`, `#ZBl`, `#ZB5` `()Ljava/lang/String;`, `#ZBg ()Ljava/util/Date;` | The cookie-interface call in Burp's Montoya `Cookie`'s `name()`, `value()`, `domain()`, `path()`, `expiration()` |
| `cookie.set_secure` / `set_http_only` | M `burp.Zta3#ZvF (Z)V`, `#ZvG (Z)V` | The method switching on `"secure".hashCode()` and `"httponly".hashCode()`: the `(Z)V` in each case's branch |
| `cookie.secure` / `http_only` | M `burp.Zi3f#ZBx ()Z`, `#ZBA ()Z` | Cookie-interface `()Z` implemented as a read of the field the setter writes |
| `bchecks.registry` | F `burp.Zvf7#ZE : burp.Zvfp` | Burp's Montoya `BChecks`: its only field |
| `registry.importer` | F `burp.Zao#ZQ : burp.Zic9` | In the registry implementation with the most fields, the field its `(String, boolean)` import reads |
| `registry.extensions` | F `burp.Zao#ZV : burp.Zza7` | Registry field whose class has a `List<X>`, X having a field of the enum with `JAVA_LOCAL_JAR` |
| `importer.store` | F `burp.Zsw4#ZY : burp.Zv0o` | Importer implementation's field whose type declares `()ObservableList` |
| `bcheck_store.list` | M `burp.Zv0o#ZU ()Ljavafx/collections/ObservableList;` | That method |
| `bcheck_store.delete` | M `burp.Zv0o#Zh (Ljava/util/Collection;)V` | `(Collection)V` whose implementation creates `lambda$remove$0` |
| `bcheck.id` / `name` | M `burp.Zf43#ZA ()I`, `#ZF ()Ljava/lang/String;` | The model call in the store's `lambda$script$0` / `lambda$scriptByName$0` |
| `bcheck.file` | M `burp.Zf43#Ze ()Ljava/nio/file/Path;` | The model's only `()Path` |
| `bcheck.script` / `loaded` | M `burp.Zf43#Zu ()Ljava/lang/String;`, `burp.Zadl#ZT ()Z` | Tool annotated `McpBurpTool.LIST_BCHECKS` → its service's `()List` that builds a record: the second model `()String` and the `()Z` passed to it |
| `bambda.store` | F `burp.Ziz#ZD : burp.Zwa1` | Burp's Montoya `Bambda`: its field whose type declares `()ObservableList` |
| `bambda_store.list` | M `burp.Zwa1#ZI ()Ljavafx/collections/ObservableList;` | That method |
| `bambda_store.delete` | M `burp.Zwa1#Z_ (Lburp/Zlw;)V` | Store `(Model)V`, the model declaring `id()` and `source()` |
| `proxy.history_source` | F `burp.Zo2o#Zg : burp.Zziv` | Burp's Montoya `Proxy`: the field `history()` reads |
| `history_source.tool` | F `burp.Zth_#ZA : burp.Zjqq` | In the source implementation's `()List` that `history()` calls: the field read |
| `proxy_tool.history_model` / `history_model.list` | M `burp.Zjqq#ZpG ()Lburp/Zhyz;`, `burp.Zhyz#ZJd ()Lburp/Zvqz;` | The next two calls there; the second returns an `ObservableList` |
| `history.entry_row` | F `burp.Zwqh#Zh : burp.Zidt` | The class the list's snapshot method creates per element: its field of the element type |
| `history.item_entry` | F `burp.Zeul#ZC : burp.Zjza` | The `ProxyHttpRequestResponse` Burp's `Proxy` creates: its field typed as the entry interface |
| `sitemap.issues` | F `burp.Zft7#ZX : burp.Zpl2` | Burp's Montoya `SiteMap` (most fields): its field of the issue store type |
| `issues.list` | M `burp.Zpl2#ZX (Ljava/util/function/Predicate;)Ljava/util/List;` | The store's only `(Predicate)List` |
| `issues.delete` | M `burp.Zpl2#Zf (Ljava/util/Collection;)V` | The `(Collection)V` in `lambda$deleteIssue$0` |
| `issues.updated` | M `burp.Zpl2#Za (Ljava/util/Collection;)V` | The store `(Collection)V` in `lambda$changeSeverity$0` (and `lambda$changeConfidence$0`) |
| `issue.severity` / `set_severity` | M `burp.Zz7a#ZBe ()B`, `#Zm (B)V` | The `()B` and `(B)V` in `lambda$changeSeverity$0` |
| `issue.confidence` / `set_confidence` | M `burp.Zz7a#ZBI ()B`, `#ZR (B)V` | The same in `lambda$changeConfidence$0` |
| `issue.serial` | M `burp.Zz7a#ZBu ()J` | The `()J` in `lambda$findIssue$1` |
| `issue.inner` | F `burp.Zpl7#Zz : burp.Zz7a` | Montoya `AuditIssue` implementation that is `burp.Proxyable`: its field of the issue type |
| `issue.severity_of` / `confidence_of` | M `burp.Za2q#Zz (B)L…/AuditIssueSeverity;`, `#Zj (B)L…/AuditIssueConfidence;` | The only static `(B)AuditIssueSeverity` / `(B)AuditIssueConfidence` |
| `sitemap.target` / `target.store` | F `burp.Zft7#Zs : burp.Zt1g`, `burp.Z_9q#ZZ : burp.Zh_u` | SiteMap field whose implementation holds a field typed as an interface extending the issue store and declaring `(Consumer)V` |
| `sitemap_store.hosts` | M `burp.Ztv6#ZF ()Ljava/util/Collection;` | The only `()Collection` among the store's super-interfaces |
| `sitemap_store.remove` | M `burp.Zh_u#Zz (Lburp/Zeih;)Z` | Store `(Entry)Z` whose implementation calls `entry.(Entry, X)V` (detach from the parent) |
| `sitemap_store.walk` | M `burp.Zh_u#ZE (Ljava/util/function/Predicate;)Ljava/util/List;` | The store's own `(Predicate)List` not of issues (it tests every node) |
| `sitemap_entry.url` | M `burp.Zjvu#ZOf ()Lburp/Zpif;` | The entry call Montoya's `SiteMapNode.url()` turns into the URL with `toString()` |
| `extensions.list` | M `burp.Zza7#Zh ()Ljava/util/List;` | The manager's `()List<Extension>` |
| `extension.type` | M `burp.Zu0#ZR ()Lburp/Zodq;` | Its only method returning the `JAVA_LOCAL_JAR` enum |
| `extension.name` | M `burp.Zu0#ZN ()Ljava/lang/String;` | `()String` that picks one of two String fields on a `()Z` of its own (BApp name or file name) |
| `extension.file` | F `burp.Zu0#ZL : java.lang.String` | The String field the widest constructor stores its first String parameter in |
| `extension.loaded` | M `burp.Zu0#Zl ()Z` | `()Z` getter of the flag a `(X)V` sets to `x != null` |
| `organizer.store` | F `burp.Zha9#Zb : burp.Zfxs` | Burp's Montoya `Organizer`: its field typed as an interface with `()List` |
| `organizer_store.list` | M `burp.Zfxs#ZX ()Ljava/util/List;` | The store's `()List<Item>` (Item: what Montoya's `OrganizerItem.id()` reads) |
| `organizer_item.id` | M `burp.Zsc7#ZOR ()I` | The `()I` Montoya's `OrganizerItem.id()` calls |
| `organizer.model` | F `burp.Zt1t#Zy : burp.Zz06` | Store implementation's field whose class creates `lambda$removeEntries$0` |
| `organizer_model.remove` / `set_status` | M `burp.Zz06#Za (Ljava/util/List;)Ljava/util/concurrent/CompletableFuture;`, `#ZZ (Ljava/util/List;Lburp/Zen2;)V` | The model methods creating `lambda$removeEntries$0` / `lambda$setEntriesStatus$0` |
| `repeater.tool` | F `burp.Zscn#ZA : burp.Z_tk` | Burp's Montoya `Repeater`: the field its `lambda$sendToRepeater$N` reads |
| `repeater_tool.ui` | F `burp.Ztm9#ZX : burp.Zwf0` | The tool implementation's field typed as a Burp class |
| `repeater_ui.manager` / `repeater_manager.tabs` | F `burp.Zwf0#Zx : burp.Zhm2`, `burp.Zhm2#Z_ : java.util.List` | UI field whose class has a `List<Tab>`, Tab an interface with `()Component` |
| `repeater_tab.title` | M `burp.Zs61#Zc ()Ljava/lang/String;` | The tab `()String` its implementations return from `toString()` |
| `repeater_tab.request` / `message.bytes` | M `burp.Zpvs#ZC ()Lburp/Zhzg;`, `burp.Zhzg#ZC ()Lburp/Z_o0;` | Tab implementation method returning a message class that has a `()Holder` (Holder: what `sendToRepeater` turns Montoya's bytes into) |
| `bytes.array` | M `burp.Z_o0#ZwH ()[B` | The holder's abstract `()[B` |

## Behaviour seen on Burp 2026.11.3
- **Crawl end** (`crawl.task` → `task.ended`): turns true when the Dashboard shows "Crawl finished", while `sitemap_new_entries` would keep the idle timer running 2 more minutes.
- **Cookie jar**: Burp's own remove looks cookies up by name only, so Raijin removes by identity under the map's and the domain list's locks. The jar is in memory. A removal does not notify an open Cookie jar viewer (reopen it); an addition through Montoya does.
- **BChecks**: the store's delete also deletes the `.bcheck` file; Burp's BCheck ids are session numbers, reassigned at each start. Burp 2026.11.3 has no per-BCheck enabled flag (scan configurations choose BChecks), so there is no enable/disable.
- **Bambdas**: the library list is a JavaFX list behind a Swing table; Raijin calls the store on the Swing event thread. A filter or column already applied keeps its own copy of the source.
- **Proxy history**: delete and clear are the list's `removeAll`/`clear`, as Burp's own menu does.
- **Dashboard**: Burp gives a Montoya `Audit` no handle on its task, so an audit started by Raijin is paused or cancelled by its `burp-<n>` id; a crawl is linked through `crawl.task`. `task.ended` is true for a cancelled task too. Cancel is the task's own `task.cancel`: the task stays listed, cancelled. Burp's agentic cancel goes through the engine's `(I)V` instead, which drops the task from the engine (the same call the Dashboard's delete makes), so Raijin does not use it.
- **Issues**: severity codes HIGH 4, MEDIUM 3, LOW 2, INFORMATION 1, FALSE_POSITIVE -1; confidence CERTAIN 3, FIRM 2, TENTATIVE 1. Raijin reads them from Burp's converters instead of hardcoding.
- **Site map**: host nodes' URLs are `scheme://host[:port]/`; a folder's has no trailing slash (`https://h/a`), and a host's root request shares the host node's URL. `ZUH()` on a node is the host's IP address, not its name. Removing a node detaches its whole subtree; Montoya's `SiteMap` no longer lists it.
- **Organizer**: status and delete go through the Organizer table model (it updates the table and the project); setting a status on an item alone would not tell the table.
- **Extensions**: Raijin's own entry gives name "Raijin", the jar path, `JAVA_LOCAL_JAR`, loaded.

## Probed and not added (Burp 2026.11.3)
- **Repeater tab rename**: the tab's title setter (`Zs61.ZV(String)`) changes the model's title, but the tab label in the UI keeps the old one; no single call renames both.
- **Repeater tab close**: no Burp method closes a tab; removing it from the tab pane alone would leave Burp's tab list stale.
- **Intruder tabs**: the lead `Z_01.ZR()` lists Intruder's payload lists ("Fuzzing - quick", "Usernames", ...), not tabs, and no other call listing Intruder tabs turned up.
