# Smoke test với Burp UI: scan task, Turbo task, BCheck check (chưa chạy)

Trạng thái: đã chạy ngày 2026-11-29, cả 7 mục đạt sau hai lần sửa (S3: script của test; S4: rule E14 hạ xuống warning). Lab: "Method-based access control can be circumvented" (`administrator:admin`, `wiener:peter`). Chạy khi Burp UI đang mở và người dùng đã mở một Academy lab.

Phạm vi: những gì unit test không kiểm được vì cần Burp thật.
- `scanner_task.status` có trả `state`/`ended_by` đúng với Burp thật không. Montoya không báo task kết thúc, crawl không có status message.
- Huỷ một MCP task đang theo `turbo_run.start` có dừng run thật không.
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

## Bảng kiểm

| # | Kiểm gì | Cách | Kỳ vọng | Kết quả |
|---|---|---|---|---|
| S1 | Audit theo dõi bằng MCP task kết thúc theo trạng thái Burp | `live_followed_scans_end_by_burp_state`, phần `scanner.start_audit` (`audit_mode` `light`, tối đa 15 phút) | Task `Completed`, `ended_by` là `status` hoặc `idle`. Ghi lại mọi `status` test in ra | Đạt. `ended_by` `status`, Burp `status` `finished`, `state` `ended`, 29 request, 0 issue |
| S2 | Crawl theo dõi bằng MCP task kết thúc | Cùng test, phần `scanner.start_crawl` (tối đa 30 phút) | Task `Completed`, `ended_by` là `idle` (crawl không có status message) | Đạt. `ended_by` `idle` (`idle_ms` 120246), `status` vẫn là `running`, `request_count` 0, `sitemap_new_entries` 6 |
| S3 | Huỷ task theo `turbo_run.start` thì run dừng | `live_cancelling_a_followed_turbo_run_stops_it` | Task `Cancelled` trong 30 s; trong 30 s tiếp theo, run đầu của `turbo_run.list` không còn `running` | Đạt sau khi sửa test. Lần đầu task `Completed`, vì run `failed` ngay khi khởi động: `Engine.AUTO owns concurrentConnections, requestsPerConnection, and pipeline`. Script đã thêm `engine=Engine.THREADED`. Lần sau run `exited-early` (`Reqs: 2 ... Cancelled`) |
| S4 | Burp đồng ý với BCheck check trên fixture | `live_burp_agrees_with_the_bcheck_check`, phần fixture | Mọi file `valid/` import được (`status` `deployed`) rồi bị gỡ. Mọi file `invalid/` bị gate trả `invalid_arguments`; với `"validate":false` thì Burp từ chối | Đạt sau khi sửa. 6/6 `valid/` được `deployed`. Gate chặn 12/12 `invalid/`, Burp từ chối 11/12 (`Unexpected token ...`). Burp load `define-in-run-for-each.bcheck` không lỗi, nên E14 thành warning và fixture chuyển sang `warn/`. 11 fixture còn lại đã chạy lại qua `raijin mcp` bằng script ngoài, chưa chạy lại cả test |
| S5 | Script Raijin tự sinh qua được BCheck check | Cùng test, phần templates và dry run | Mọi `templates[].example` của `custom_check.bcheck_templates` và mọi `script` của 6 lần `custom_check.bcheck_dry_run` đều không có lỗi | Đạt: 7/7 template, 6/6 dry run |
| S6 | (thủ công, từ thay đổi webapp-testing) Hai identity, mỗi cái một listener | Theo `guide {"topic":"webapp-testing/references/identities.md"}`: listener 8081 và 8082, mỗi cái một ShardBrowser profile. Đăng nhập lab bằng `wiener` và, nếu lab có, bằng user thứ hai. Sau đó `run {"do":"proxy_history","count":20,"listener_port":8082}` | Chỉ thấy traffic của B | Đạt: A = `administrator`, B = `wiener`. Lọc 8082 cho 11 dòng của lab, đều có `listener_port` 8082 (`POST /login`, `/my-account?id=wiener`); lọc 8081 cho 13 dòng (`id=administrator`, `/admin`). Gọi qua Tool API `/api/v1` vì MCP của phiên trỏ vào target khác |
| S7 | (thủ công) `ask_user` trong Claude Code | `run {"do":"ask_user","message":"Pick one","choices":["a","b"]}` | Claude Code hiện picker và trả về lựa chọn | Đạt: `{"action":"accept","answer":"a"}` |

## Xử lý khi khác kỳ vọng
- **S1**: Burp UI báo audit đã xong mà `ended_by` là `idle`. Thêm từ trong `status` cuối cùng vào `AuditAuthRules.ENDED` và thêm một case vào `AuditAuthRulesTest`.
- **S3**: run vẫn chạy sau khi task bị huỷ. Kiểm `turbo_run.stop` với một script bị nghẽn ở queue.
- **S4, Burp load một fixture invalid mà không lỗi**: rule đó phải thành warning. Chuyển nó từ errors sang warnings trong `crates/bcheck/src/analyze.rs`, chuyển fixture sang `warn/` kèm message của nó.
- **S4, Burp từ chối một fixture valid**: thu hẹp grammar (`bcheck.pest`) hoặc analysis và thêm một fixture invalid.
- **S5**: một script tự sinh không qua `bcheck::check`. Nếu Burp import script đó sạch thì nới check ra; nếu không thì sửa generator trong `BCheckBridge.kt`.

Đã biết trước khi chạy, từ PortSwigger BCheckChecker-1.9 (chỉ kiểm cú pháp): nó cũng từ chối 11/12 fixture `invalid/`. Nó cho qua `define-in-run-for-each.bcheck`, nên S4 là nơi quyết định rule E14. Nó coi `warn/passive-tag-sends.bcheck` là lỗi, đây là quy định của repo BChecks chứ không phải của Burp. Nó cũng đòi `name:` ngay sau `language:`, còn Raijin cho các field metadata theo thứ tự bất kỳ.

## Dọn dẹp
- Xoá các check đã import trong Extensions > Custom scan checks, theo tên trong metadata của các fixture `valid/`: Debug banner, Expression evaluated, Referer fetched by the server, Backup copy served, Server status page exposed, X-Forwarded-Host reflected. Nếu S4 từng load `define-in-run-for-each.bcheck` thì xoá thêm "Define used in run for each". `custom_check.bcheck_remove` chỉ gỡ check khỏi danh sách của Raijin (`still_active_in_burp: true`).
- Để Burp UI chạy tiếp cho người dùng, hoặc `raijin down` trong `/tmp/raijin-smoke`.
