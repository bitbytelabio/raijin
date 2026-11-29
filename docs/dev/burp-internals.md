# Burp internals pinned to one Burp build

`bridge/BurpInternals.kt` reads what Montoya leaves out from Burp's own objects by reflection. Today that is one value: whether a crawl has ended (`Crawl.statusMessage()` throws `UnsupportedOperationException`), reported by `scanner_task.status` as `ended_by` `task_state`.

Burp's classes are obfuscated and renamed in every build, so the names are pinned to one build: `BurpInternals.VERSION` (`2026.11.3`) and `BurpInternals.BUILD` (Montoya `Version.buildNumber()`, `20261103000055239`). On any other build, or when a name is missing, the read returns null and the crawl ends `idle` as before (2 minutes after its counters stop moving). Nothing fails; crawls just end later.

## Reference: the decompiled jar
`burp-ref/<version>/` holds Burp's jar decompiled with jadx. It is PortSwigger's code: git-ignored, never committed.

```bash
JAVA_OPTS=-Xmx12g jadx -e --export-gradle-type simple-java -j 8 --show-bad-code \
  -d burp-ref/<version> "/Applications/Burp Suite.app/Contents/Resources/app/burpsuite.jar"
```
jadx skips some classes of the full jar (2026.11.3: the crawl and task classes below). Decompile those alone:
```bash
unzip -qo "/Applications/Burp Suite.app/Contents/Resources/app/burpsuite.jar" 'burp/Z_5.class' -d /tmp/bx
jadx --show-bad-code -d /tmp/bx/out /tmp/bx/burp/Z_5.class
```

## The chain (2026.11.3)
| Step | Class | Name | What it is |
|---|---|---|---|
| Montoya `Crawl` | `jdk.proxy*` | | A `java.lang.reflect.Proxy` |
| Its handler | `burp.Zo7d` | field `ZX` | The implementation, `burp.Z_5` (implements `burp.api.montoya.scanner.Crawl`) |
| `burp.Z_5` | | field `Zs` | The scanner task, `burp.Zru` (impl `burp.Zpo_`) |
| `burp.Zru` | | `ZL()` | `stopped.get() \|\| Zvqb.ZV()`: true once the task finished or was stopped |

Seen live on 2026.11.3: `ZL()` turns true when the Dashboard shows "Crawl finished" (about 25-30 s into a crawl of an Academy lab), while `sitemap_new_entries` keeps Raijin's idle timer running for 2 more minutes.

## Updating for a new Burp release
1. Get the build number. `burp.version` reports `version` and `build` but not `buildNumber()` (2026.11.3 build 55239 gives `20261103000055239`); read it from a Turbo script: `turbo.Utils.getMontoyaApi().burpSuite().version().buildNumber()`.
2. Decompile the new jar into `burp-ref/<version>/` (above).
3. Follow the chain: the class implementing `burp.api.montoya.scanner.Crawl` (its `statusMessage()` throws); its field whose type is the task interface; on that interface's implementation, the boolean method that ORs the stopped flag with the "finished" flag.
4. Update `VERSION`, `BUILD` and the three names in `BurpInternals.kt`.
5. Rebuild, `raijin up --ui`, run S2 of `docs/dev/test/burp-ui-live-smoke.md`: `ended_by` must be `task_state`, and the Dashboard must show the crawl finished.
