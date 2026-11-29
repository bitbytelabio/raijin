# Smoke test với Burp UI: scan task, Turbo task, BCheck check, Burp AI

Trạng thái: đã chạy ngày 2026-11-29, cả 7 mục đạt sau hai lần sửa (S3: script của test; S4: rule E14 hạ xuống warning). Sau đó S2 và S3 được viết lại để kiểm đúng hợp đồng và thêm S8; S3 và S8 đã chạy lại và đạt trên một lab khác, S2 xem dòng của nó. Lab lần đầu: "Method-based access control can be circumvented" (`administrator:admin`, `wiener:peter`). Chạy khi Burp UI đang mở và người dùng đã mở một Academy lab.

Phạm vi: những gì unit test không kiểm được vì cần Burp thật.
- `scanner_task.status` có trả `state`/`ended_by` đúng với Burp thật không. Montoya không báo task kết thúc, crawl không có status message.
- Huỷ một MCP task đang theo `turbo_run.start` có dừng run thật không.
- Burp AI tắt mặc định khi `raijin up`.
- `bcheck::check` (crate `crates/bcheck`) có khớp với lúc Burp import BCheck không.
- Hai mục còn lại từ thay đổi webapp-testing: hai identity trên hai listener, và `ask_user` trong Claude Code.

## Chuẩn bị
1. Build: `./gradlew build` (JDK 25) → `build/libs/raijin.jar`; `cargo build --locked -p cli`.
2. Target tạm: `mkdir -p /tmp/raijin-smoke && cd /tmp/raijin-smoke && <repo>/target/debug/raijin init --no-mcp`.
3. Mở Burp UI: `RAIJIN_JAR=<repo>/build/libs/raijin.jar <repo>/target/debug/raijin up --ui`. Nếu `up` báo trùng port thì dừng lại, hỏi người dùng dùng Burp nào.
4. Người dùng mở một Academy lab trong browser của Burp và copy URL của lab.
5. `export RAIJIN_LIVE_TARGET=/tmp/raijin-smoke RAIJIN_LIVE_URL=<lab url> RAIJIN_JAR=<repo>/build/libs/raijin.jar`.

## Chạy
```bash
cargo test --locked -p cli --test mcp_gateway live_ -- --ignored --nocapture --test-threads=1
```
Các test `live_*` ở cuối `crates/cli/tests/mcp_gateway.rs`. Nếu thiếu `RAIJIN_LIVE_TARGET` hoặc `RAIJIN_LIVE_URL`, test panic ngay.

Chạy riêng một mục: thay `live_` bằng filter của mục đó, ví dụ S2 `live_followed_crawl`, S3 `live_cancelling`, S8 `live_burp_ai`. Sau khi sửa Kotlin phải `./gradlew build` lại và khởi động lại Burp bằng `raijin up` để Burp nạp jar mới.

## Bảng kiểm

| # | Kiểm gì | Cách | Kỳ vọng | Kết quả |
|---|---|---|---|---|
| S1 | Audit theo dõi bằng MCP task kết thúc theo trạng thái Burp | `live_followed_audit_ends_by_burp_state` (`scanner.start_audit`, `audit_mode` `light`, tối đa 15 phút) | Task `Completed`, `ended_by` là `status` hoặc `idle`. Ghi lại mọi `status` test in ra | Đạt. `ended_by` `status`, Burp `status` `finished`, `state` `ended`, 29 request, 0 issue. Chạy lại trên jar mới (2026-11-29, project `s2fresh`, sau S2): `ended_by` `status`, `finished`/`ended` sau 17 s, 1 request, 0 issue |
| S2 | Crawl theo dõi bằng MCP task kết thúc khi Burp xong crawl | `live_followed_crawl_ends_when_the_site_map_stops_growing` (`scanner.start_crawl`, tối đa 30 phút; lab hoặc project Burp chưa crawl lần nào) | Task `Completed`, `ended_by` `task_state` trên Burp 2026.11.3 (build `BurpInternals` ghim), `idle` trên build khác. `status` là null, không phải `running`; `sitemap_new_entries` > 0; không có `request_count` 0. Sau đó, khi Burp vẫn mở, Dashboard hiện task crawl `Finished` (Raijin không xoá nó) | Đạt (2026-11-29, Burp 2026.11.3). Lần 1: `ended_by` `idle` sau 155 s, `sitemap_new_entries` 41, `status` null, không có `request_count`; Dashboard hiện "Crawl finished" khoảng 2 phút trước Raijin, vì Montoya không cho crawl tín hiệu kết thúc (`Crawl.statusMessage()` ném `UnsupportedOperationException`). Sau khi thêm `BurpInternals` (đọc trạng thái task của Burp, ghim theo build, `docs/dev/burp-internals.md`): `ended_by` `task_state` sau 35 s, `idle_ms` 10020, Dashboard cũng báo xong. Kỳ vọng thêm: trên build Burp khác, `ended_by` là `idle`. Chạy lại trên project Burp mới (`raijin up s2fresh`) và lab mới: `ended_by` `task_state` sau 25 s, `sitemap_new_entries` 40, `status` null; Dashboard hiện task crawl "Crawl finished" |
| S3 | Huỷ task theo `turbo_run.start` thì run dừng | `live_cancelling_a_followed_turbo_run_stops_it` | Run mới của task (`run_id` chưa có trước đó) `running` và đã gửi request trước khi huỷ. Task `Cancelled` trong 30 s; run thành `exited-early` hoặc `completed` trong 30 s, số request (`result_count` + `fails`; script thêm mọi response vào `table`) không đổi 5 s sau đó; run bị xoá cuối test | Đạt sau khi sửa test (2026-11-29). Lần đầu test hết 30 s chờ run gửi: run có `Reqs: 29` nhưng `result_count` 0, vì `result_count` đếm dòng script thêm vào `table` chứ không đếm request; script giờ gọi `table.add(req)`. Lần sau run `exited-early` (`Reqs: 1 ... Cancelled`), 1 request, không đổi 5 s sau đó, run đã xoá |
| S4 | Burp đồng ý với BCheck check trên fixture | `live_burp_agrees_with_the_bcheck_check`, phần fixture | Mọi file `valid/` import được (`status` `deployed`) rồi bị gỡ. Mọi file `invalid/` bị gate trả `invalid_arguments`; với `"validate":false` thì Burp từ chối | Đạt sau khi sửa. 6/6 `valid/` được `deployed`. Gate chặn 12/12 `invalid/`, Burp từ chối 11/12 (`Unexpected token ...`). Burp load `define-in-run-for-each.bcheck` không lỗi, nên E14 thành warning và fixture chuyển sang `warn/`. 11 fixture còn lại đã chạy lại qua `raijin mcp` bằng script ngoài, chưa chạy lại cả test |
| S5 | Script Raijin tự sinh qua được BCheck check | Cùng test, phần templates và dry run | Mọi `templates[].example` của `custom_check.bcheck_templates` và mọi `script` của 6 lần `custom_check.bcheck_dry_run` đều không có lỗi | Đạt: 7/7 template, 6/6 dry run |
| S6 | (thủ công, từ thay đổi webapp-testing) Hai identity, mỗi cái một listener | Theo `guide {"topic":"webapp-testing/references/identities.md"}`: listener 8081 và 8082, mỗi cái một ShardBrowser profile. Đăng nhập lab bằng `wiener` và, nếu lab có, bằng user thứ hai. Sau đó `run {"do":"proxy_history","count":20,"listener_port":8082}` | Chỉ thấy traffic của B | Đạt: A = `administrator`, B = `wiener`. Lọc 8082 cho 11 dòng của lab, đều có `listener_port` 8082 (`POST /login`, `/my-account?id=wiener`); lọc 8081 cho 13 dòng (`id=administrator`, `/admin`). Gọi qua Tool API `/api/v1` vì MCP của phiên trỏ vào target khác |
| S7 | (thủ công) `ask_user` trong Claude Code | `run {"do":"ask_user","message":"Pick one","choices":["a","b"]}` | Claude Code hiện picker và trả về lựa chọn | Đạt: `{"action":"accept","answer":"a"}` |
| S8 | Burp AI tắt mặc định | `live_burp_ai_is_off` (`burp.export_user_config`, `paths` `["user_options.ai"]`; target của `raijin init` không đặt `burp_ai`) | `user_options.ai.enabled` `false`; Settings > AI trong Burp cũng tắt | Đạt (2026-11-29): `enabled` `false`. Đối chứng: với `burp_ai = true` trong `raijin.toml` và `raijin up` lại, Burp xuất `{"user_options":{"ai":{"enabled":true}}}`, nên Burp đọc key `ai` của overlay. Người dùng xác nhận Settings > AI tắt trong Burp UI |
| S9 | Burp internals khớp build đang chạy | `live_burp_internals_resolve` (`burp.internals`) | `supported: true`, mọi anchor `ok` | Đạt (2026-11-29, Burp 2026.11.3, 86 anchor) |
| S10 | Cookie jar: edit, delete, clear | `live_cookie_jar_edit_clear_remove` (domain `raijin-smoke.invalid`) | `cookie_jar_edit` `new_value:"2"`, `secure:true` → `cookie_jar_get` thấy value `2`, `secure: true`; `cookie_jar_delete` → `method: "removed"`, không còn trong `get`; hai cookie rồi `cookie_jar_clear` → `removed: 2`. Thủ công: mở lại Cookie jar (Settings > Sessions) thấy giống vậy | Đạt (2026-11-29) |
| S11 | Gỡ BCheck và Bambda khỏi Burp | `live_bcheck_and_bambda_remove` | `bcheck_list` có check với `burp_id`, `deployed_by_raijin: true`; `bcheck_remove` → `removed_from_burp: true`, file `.bcheck` bị xoá, không còn trong list; `bambda.import` → `bambda.list` có id → `bambda.remove` → hết. Thủ công: Extensions > BChecks và Bambda library không còn | Đạt (2026-11-29) |
| S12 | Xoá item Proxy history | `live_proxy_history_delete` (GET `<lab>/?raijin-smoke=<nonce>` qua proxy listener, id từ `proxy_history_search`) | `proxy_history_edit.delete` → `deleted: 1`, search không còn gì. `clear` chỉ kiểm thủ công | Đạt (2026-11-29) |
| S13 | Dashboard task: pause, resume, cancel | `live_dashboard_tasks` (`scanner.start_crawl` trên lab) | `scanner_task.list` có crawl kèm `burp_task_id` và các task `burp-<n>` của Burp; `pause` → `paused`, `resume` → `running`, `cancel` → `cancelled`. Thủ công: crawl bắt đầu trong Burp UI hiện là `burp-<n>` | Đạt (2026-11-29; lần đầu `cancel` dùng `(I)V` của engine thì task biến mất khỏi engine, nên đổi sang `task.cancel`, cờ cancelled của chính task) |
| S14 | Sửa và xoá issue | `live_issue_edit_and_delete` (`scanner.create_issue` trên URL lab) | `sitemap.get_issues` có `serial`; `issue.set_severity` `LOW` → `LOW`; `issue.mark_false_positive` → `FALSE_POSITIVE`; `issue.delete` → không còn | Đạt (2026-11-29) |
| S15 | Extension và trạng thái Organizer | `live_extensions_and_organizer` | `burp.extensions` có Raijin `loaded: true`; `organizer.send` → `organizer.set_status` `DONE` → `get_items` thấy `DONE`; `organizer.delete` → không còn | Đạt (2026-11-29) |
| S16 | Xoá site map, đọc tab Repeater | `live_sitemap_delete_and_repeater_tabs` | `sitemap.delete` theo `prefix` rồi theo `host` (`raijin-smoke.invalid`) → `sitemap.query` rỗng; `send_to_tool.repeater` với `tab_name` là nonce → `tabs.repeater_list` có tab đó, `tabs.repeater_get` trả request | Đạt (2026-11-29). Đổi tên, đóng tab Repeater và tab Intruder không làm: xem `docs/dev/burp-internals.md` |

Chạy S9–S16 (RAIJIN_LIVE_URL ở lần đạt là site tĩnh `python3 -m http.server` trên 127.0.0.1, không phải lab):
```bash
cargo test --locked -p cli --test mcp_gateway -- live_burp_internals live_cookie live_bcheck_and live_proxy_history live_dashboard live_issue live_extensions live_sitemap_delete --ignored --nocapture --test-threads=1
```

## Xử lý khi khác kỳ vọng
- **S9, anchor không `ok` hoặc `supported: false`**: Burp đã đổi build. Làm theo `docs/dev/burp-internals.md` (`./gradlew burpInternalsScan`).
- **S1**: Burp UI báo audit đã xong mà `ended_by` là `idle`. Thêm từ trong `status` cuối cùng vào `AuditAuthRules.ENDED` và thêm một case vào `AuditAuthRulesTest`.
- **S2, Dashboard vẫn hiện Crawling khi `ended_by` là `idle`**: giới hạn idle quá ngắn với crawl. Cho crawl giới hạn riêng trong `ScanProgress.endedBy` (ví dụ 300 s) và thêm một case vào `ScanProgressTest`.
- **S2, `sitemap_new_entries` là 0**: lab đã được crawl trong project này (lần chạy trước hoặc S1), nên crawl mới không thêm entry: dùng lab mới hoặc project Burp mới. Nếu lab mới mà vẫn 0, prefix của URL seed khác với URL Burp ghi vào site map; xem `sitemap.query` dưới URL đó.
- **S3, "the run ended before the cancel"**: đọc `status_message` test in ra và sửa script.
- **S3, run vẫn chạy sau khi task bị huỷ**: kiểm `turbo_run.stop` với một script bị nghẽn ở queue.
- **S3, số request còn tăng sau khi dừng**: `turbo_run.stop` không tới được engine. Xem `RunHandler.abort` và `setRequestEngine`.
- **S8, `enabled` là `true`**: Burp bỏ qua `ai` trong `--user-config-file`. Ghi `user_options.ai.enabled` vào `~/.raijin/burp-profile/UserConfigPro.json` mỗi lần `raijin up` (`burp/profile.rs`, sau `profile::ensure_seeded()`), vẫn giữ key trong overlay.
- **S4, Burp load một fixture invalid mà không lỗi**: rule đó phải thành warning. Chuyển nó từ errors sang warnings trong `crates/bcheck/src/analyze.rs`, chuyển fixture sang `warn/` kèm message của nó.
- **S4, Burp từ chối một fixture valid**: thu hẹp grammar (`bcheck.pest`) hoặc analysis và thêm một fixture invalid.
- **S5**: một script tự sinh không qua `bcheck::check`. Nếu Burp import script đó sạch thì nới check ra; nếu không thì sửa generator trong `BCheckBridge.kt`.

Đã biết trước khi chạy, từ PortSwigger BCheckChecker-1.9 (chỉ kiểm cú pháp): nó cũng từ chối 11/12 fixture `invalid/`. Nó cho qua `define-in-run-for-each.bcheck`, nên S4 là nơi quyết định rule E14. Nó coi `warn/passive-tag-sends.bcheck` là lỗi, đây là quy định của repo BChecks chứ không phải của Burp. Nó cũng đòi `name:` ngay sau `language:`, còn Raijin cho các field metadata theo thứ tự bất kỳ.

## Dọn dẹp
- Xoá các check đã import trong Extensions > Custom scan checks, theo tên trong metadata của các fixture `valid/`: Debug banner, Expression evaluated, Referer fetched by the server, Backup copy served, Server status page exposed, X-Forwarded-Host reflected. Nếu S4 từng load `define-in-run-for-each.bcheck` thì xoá thêm "Define used in run for each". Từ khi có Burp internals, `custom_check.bcheck_remove` của S4 đã xoá các check `valid/` khỏi Burp (`removed_from_burp: true`); trên build không có name map thì nó chỉ gỡ khỏi danh sách của Raijin và phải xoá tay. Check `invalid/` mà Burp load với `"validate":false` vẫn phải xoá tay (`custom_check.bcheck_list` thấy chúng với id `burp-<n>`, `bcheck_remove` xoá được).
- Run Turbo của S3 do chính test xoá (`turbo_run.delete`).
- Để Burp UI chạy tiếp cho người dùng, hoặc `raijin down` trong `/tmp/raijin-smoke`.
