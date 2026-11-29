---
description: Smoke-test Raijin via the raijin MCP on Juice Shop (changed features, or "full"), report to docs/dev/test/
argument-hint: "[full] [<git-ref>] [focus text]"
---

Smoke-test Raijin end to end and write a report. Request: `$ARGUMENTS`

Parse the request:
- the word `full` → FULL mode; otherwise CHANGED mode;
- a token that `git rev-parse --verify --quiet <token>^{commit}` accepts → BASE override;
- any remaining text → FOCUS: extra areas or behaviours the user wants checked (in CHANGED mode they are added to the changed set; in FULL mode they get extra depth).

## Hard rules
- Never modify the working tree except: the new report file in `docs/dev/test/`, scratch files under `/tmp/raijin-smoke/`, and build outputs (`build/`, `target/`) when the user approved a rebuild. No source/test/doc/config edits, no `git commit|stash|checkout|reset|clean`, no `raijin update`, no `raijin down --all`. A bug found is reported, never fixed.
- Rebuild, Burp restart and MCP reconnect only after the user approves through `ask`.
- State-changing tool calls only on data the smoke creates: prefix names/values with `raijin-smoke-<nonce>` (nonce = `date +%s`), host `raijin-smoke.invalid` for Burp-local objects, or the Juice Shop origin. Never wipe user data (`proxy_history_edit` `clear`, `sitemap.delete` outside the smoke host, cookie jar clear outside the smoke domain): mark such actions "Bỏ qua (phá dữ liệu người dùng)". Clean up everything the smoke created before writing the report.
- Scanning/fuzzing only against the Juice Shop origin; scanner audits `audit_mode` `light`.
- Use the connected raijin MCP: `guide` / `run` / `browser`. Read a tool's inputSchema with `guide {"topic":"<tool or tool.action>"}` before the first call; never guess parameters. Results returned as `{saved_to, preview}` are parsed with `jq`, never read whole.
- Every claim in the report comes from a call you made; quote the call and the relevant part of the response.

## 1. Juice Shop
1. `docker info >/dev/null 2>&1` fails → run `orb start` once, retry; still failing → `ask` the user to start Docker, then retry; if it still fails stop and say so.
2. `docker inspect juiceshop 2>/dev/null | jq -r '.[0].State.Status'`:
   - empty (no container) → `docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest`;
   - `exited`/`created` → `docker start juiceshop`;
   - `running` → reuse.
3. URL: first line of `docker port juiceshop 3000/tcp` → `http://<host>:<port>`; host `0.0.0.0` or `[::]` → `127.0.0.1`. Call it JUICE.
4. Wait up to 120 s: `curl -sf JUICE/rest/admin/application-version` until it answers; record the version JSON for the report. Never answers → stop and report.

## 2. Diff
1. HEAD=`git rev-parse HEAD`; DIRTY=`git status --porcelain` (non-empty = dirty).
2. BASE: the override if given; else newest report `ls -t docs/dev/test/smoke-*.md 2>/dev/null | head -n 1`, its `Commit:` line via `sed -n 's/^Commit: \([0-9a-f]\{40\}\).*/\1/p'`, accepted only if `git merge-base --is-ancestor <sha> HEAD`; else `HEAD~1`. Record how BASE was chosen.
3. Collect: `git log --oneline BASE..HEAD`, `git diff --stat BASE` (working tree vs BASE, so uncommitted changes are included), `git ls-files -o --exclude-standard` (untracked; ignore `.omp/`), then read `git diff BASE -- <path>` for every changed source file.
4. CHANGED mode: turn the diff into a list of features to smoke with this table (a file can map to several rows):

| Changed path | Smoke | How to find what to call |
|---|---|---|
| `src/main/kotlin/io/bitbytelab/raijin/tools/<area>/*Tools.kt` | each tool whose `addTool(name = "...")` block the diff touches | `guide {"topic":"<name>"}`; grouped `tool.action` names come from `tools/ToolConsolidation.kt` (`GROUPS`) |
| `bridge/*.kt`, `bridge/internals/**` | tools that call a changed function | `lsp` references (or `grep`) on the changed function names under `tools/`; internals also `run {"do":"burp.internals"}` |
| `core/**`, `transport/**`, `safety/**`, `tools/Tool*.kt` | the changed behaviour itself (e.g. argument parsing, clamping `<param>_clamped_to`, enum validation, error envelope `code`/`usage`/`example`/`retry`, Host/Origin checks with `curl` on `api_url`), plus one read-only call in 5 different domains as regression | read the diff |
| `turbo/**`, `tools/turbo/**`, `bridge/TurboBridge.kt` | `turbo_run` start → status → stop/delete on JUICE | `guide {"topic":"turbo_run"}` |
| `src/main/resources/turbo-docs/**` | `turbo_docs` `get_docs` for each changed topic | |
| `src/main/resources/catalog/tools.json`, `ToolDomains.kt`, `ToolConsolidation.kt` | `guide` listing and `guide` topic of each changed tool | |
| `src/main/resources/burp-internals/**` | `run {"do":"burp.internals"}`: `supported: true`, anchors `ok` | |
| `ui/**` | Burp UI behaviour: only checkable when the instance `mode` is `ui`; otherwise `ask` whether to restart with `raijin up --ui` or mark "Chưa kiểm (UI)" | |
| `crates/cli/src/mcp/**` | gateway: `guide`, `run`, `run {"batch":[…],"bail":true}`, wrong/unknown params (error JSON with `code`, `usage`, `example`, `retry`), spill to `{saved_to, preview}` on a large result | read the diff |
| `crates/cli/src/browser/**`, `crates/agent-browser/**` | `browser {"do":"browser.actions"}`, then the changed actions on JUICE (open, snapshot, click) | |
| `crates/cli/src/history/**`, `crates/bproj/**` | `history` domain tools via `run` and `./target/release/raijin history list -F json --limit 5` (offline, read-only) | `guide {"topic":"history"}` |
| `crates/cli/src/graph/**` | the graph tools listed by `guide` on JUICE traffic | `guide` |
| `crates/cli/src/skills/**` | `guide {"topic":"<skill>"}` renders; run 2 of its inline `run {...}` calls on JUICE | |
| `crates/cli/src/data/**` | `./target/release/raijin data list --json` and the data tools in `guide` | |
| `crates/bcheck/**` | `custom_check.bcheck_validate` / `bcheck_dry_run` with one valid and one invalid script | |
| `crates/cli/src/burp/**`, `init.rs`, `jar.rs`, `config.rs` | `./target/release/raijin status --json`; `up`/`down` only after `ask` (it restarts the user's Burp) | |
| `build.gradle.kts`, `gradle/**`, `Cargo.toml`, `Cargo.lock` | dependency bump: one read-only call per domain listed by `guide` | |
| `docs/**`, `CHANGELOG.md`, `src/test/**`, `crates/*/tests/**` only | nothing to smoke at runtime; say so in the report | |

   For each feature write down, before calling anything: what changed (commit/file), the expected behaviour (from the diff, the commit message, the tool description), the happy path, and 1–3 edge cases the change could break (empty/invalid input, limits, error message).
5. FULL mode: the feature list is every domain and every tool/action that `guide` lists, plus everything in the CHANGED table that the diff touches.
6. Nothing to smoke (CHANGED mode, diff has no runtime file and no FOCUS) → still do steps 3–4 and 6 with a regression sweep (one read-only call per domain), and say so in the report.

## 3. Build freshness (runs on every invocation)
Compute, from the repo root (macOS `stat -f %m` gives epoch seconds):
- JAR_STALE: `find src/main build.gradle.kts settings.gradle.kts gradle.properties gradle -type f -newer build/libs/raijin.jar | head` prints anything, or the jar is missing.
- CLI_STALE: `find crates Cargo.toml Cargo.lock -path '*/target' -prune -o -type f -newer target/release/raijin -print | head` prints anything, or the binary is missing.
- BURP_STALE: `./target/release/raijin status --json` has no project with `state` `running`, or `.raijin/instances/<project>.json` `.jar` ≠ `$PWD/build/libs/raijin.jar`, or `.started_at_ms / 1000` < jar mtime.
- MCP_STALE: among `pgrep -f 'target/release/raijin mcp'` keep the pids whose cwd (`lsof -a -p <pid> -d cwd -Fn`, line starting with `n`) is the repo root; take the newest start time (`LC_ALL=C ps -o lstart= -p <pid>` → `date -j -f '%a %b %d %T %Y' '<lstart>' +%s`). Stale when there is none, or it started before the jar mtime or the binary mtime. Also call `guide` (no topic): an MCP error, or the listed Burp version ≠ `version` in `build.gradle.kts`, also means MCP_STALE.

All four false → continue. Otherwise `ask` once, showing HEAD, DIRTY, each flag with the evidence (file newer than the artifact, times), with options:
- `rebuild` (preselected): rebuild and reload;
- `continue`: test the current build; the report header marks the build as lệch and lists the flags;
- `stop`: end without testing.

`rebuild` does, in order: `just jar` if JAR_STALE; `just cli` if CLI_STALE; if the jar was rebuilt or BURP_STALE: `./target/release/raijin down` then `./target/release/raijin up` (add `--ui` when the instance `mode` was `ui`), wait until `status --json` shows `running`. Build failure → stop and report the build output (no fix). Then, because the gateway process must restart after a new binary or jar, `ask` the user to run `/mcp reconnect raijin` and confirm (options `done` preselected / `stop`). Then recompute all four flags; still stale → report it in the `ask` once more with `continue`/`stop`.

## 4. Prepare Burp and traffic
1. `run` the scope tool to include the JUICE origin (`guide {"topic":"scope"}` for names).
2. Seed proxy history through the Burp proxy from `status --json` (`proxy`): `curl -s -x http://<proxy> JUICE/`, `JUICE/rest/products/search?q=apple`, `JUICE/api/Products/1`, and a login `curl -s -x http://<proxy> -H 'Content-Type: application/json' -d '{"email":"admin@juice-sh.op","password":"admin123"}' JUICE/rest/user/login` (keep the token for authenticated calls). Confirm they appear with `proxy_history`.

## 5. Test
- Work feature by feature from step 2. Per feature: happy path + the edge cases written down; compare each result with the expectation; on a mismatch, re-run once to rule out flakiness, then record the exact call and response and, read-only, the suspected source location (`path:line`).
- Group independent read-only calls with `run {"batch":[…]}`.
- Long-running tools (scanner, crawl, turbo) run as tasks with time limits: audit ≤ 15 min, turbo ≤ 2 min; crawl only in FULL mode when FOCUS asks for it.
- `live_*` cargo tests:
  - FULL mode: `RAIJIN_LIVE_TARGET="$PWD" RAIJIN_LIVE_URL=JUICE cargo test --locked -p cli --test mcp_gateway live_ -- --ignored --nocapture --test-threads=1 --skip live_followed_crawl` (add the crawl test only when FOCUS asks for it).
  - CHANGED mode: only the `live_*` tests whose `"do"` values hit a tool in the changed set (read each test body in `crates/cli/tests/mcp_gateway.rs`), same env and flags, filtered by test name.
  - Cleanup items left by them, from `docs/dev/test/burp-ui-live-smoke.md` "Dọn dẹp": imported BChecks of `live_burp_agrees_with_the_bcheck_check` (remove with `custom_check.bcheck_remove`).
- Severity: P1 = wrong result, crash, data loss, request not sent as written; P2 = wrong/misleading error, hint or schema, broken edge case; P3 = wording/cosmetic.

## 6. Report
Write `docs/dev/test/smoke-<YYYY-MM-DD>-<short HEAD>.md` (add `-2`, `-3`, … if the name exists), in Vietnamese, in the style of `docs/dev/test/burp-ui-live-smoke.md`. The `Commit:` and `Base:` lines must be exactly in this form, because the next `/smoke` reads `Commit:` as its default base:

```
# Smoke test <short HEAD>: <one-line scope>

Commit: <40-hex HEAD>
Base: <40-hex BASE> (<cách chọn: override | report <file> | HEAD~1>)
Ngày: <YYYY-MM-DD>
Chế độ: <changed | full>; yêu cầu: "<request text>"
Working tree: <sạch | có thay đổi chưa commit: N file>
```

Then sections:
- **Build**: jar/CLI mtimes, Burp pid + start time + `jar_version`, MCP pid + start time, each freshness flag; "khớp" or "lệch (tiếp tục theo yêu cầu)"; whether a rebuild/restart/reconnect happened.
- **Môi trường**: Juice Shop URL + application-version, Burp version from `guide`, proxy listener.
- **Thay đổi được kiểm**: table `| Commit/file | Tính năng | Mục test |`.
- **Bảng kiểm**: `| # | Kiểm gì | Cách | Kỳ vọng | Kết quả |`; `Cách` = the exact `run {...}` call or command; `Kết quả` = `Đạt`, `Lỗi (P1|P2|P3)` or `Bỏ qua (<lý do>)`, with the observed values.
- **Lỗi tìm được**: one subsection per bug: call, quoted response, expected, suspected `path:line`.
- **live_* tests** (if run): command, pass/fail per test, failure output.
- **Tác dụng phụ** (data left in Burp/Juice Shop) and **Dọn dẹp** (what was removed).
- **Chưa kiểm**: what was not covered and why.

Final reply to the user: report path, counts (Đạt / Lỗi / Bỏ qua), the P1/P2 list, and anything left for the user to clean up or check manually.
