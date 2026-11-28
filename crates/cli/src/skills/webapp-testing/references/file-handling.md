# File handling

Test what the server does with files and file names: uploads and how they are served back, path traversal, HTML-to-PDF export, and what errors and stored files give away.

Gating, the baseline/control/variant split and the outcomes are defined in `SKILL.md`; keep each sent set as Repeater tabs per `evidence.md`. Calls every table below relies on:
- Capture: `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`
- Send: `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}`
- Fetch a stored file: `run {"do":"http_send_request","url":"<file url>","headers":{"Cookie":"<session cookies>"}}`
- Compare: `run {"do":"analyze.diff","item1":"<baseline response>","item2":"<variant response>","type":"response"}`

Every upload stores data: ask first, use your own account, and send only harmless files. No server-side scripts, web shells or config overrides (`.htaccess`, `web.config`).

## Upload
**Essence**
- Upload checks trust what the client says (the part's `Content-Type`, the extension) or sniff a few magic bytes; neither decides how the file is served later.
- What matters is the retrieval response: its `Content-Type`, `Content-Disposition`, `nosniff`, and whether it comes from the application's own origin.
- SVG and HTML served inline on the app origin run script there; sanitizers miss namespace switches, `<use>` and animated links, and a valid image can carry script that `script-src 'self'` then allows.
- The multipart `filename` may steer the storage path when the server joins it unchecked.
- A 200 on upload proves nothing until the file is fetched back.

How to run it:
1. Upload one harmless file through the UI: `browser {"do":"page","profile_id":"<id>","cmds":["upload <sel> <abs-path>","click <submit-sel>"]}`.
2. Capture the multipart request (`run {"do":"proxy_history","count":10,"host":"<host>","method":"POST","include_request":true}`) and save it to a file. `$file` takes UTF-8 text only, so use a text or SVG file for replays.
3. Fetch the retrieval URL and record `Content-Type`, `Content-Disposition` and `X-Content-Type-Options`.
4. Replay with one change: `run {"do":"http_send_request","raw_request":{"$file":"<path>"},"host":"<host>","port":443,"use_tls":true}`.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The declared type, not the content, decides how the file is served | Baseline: the step 1 upload, fetched back. Control: replay `{"$file":"<path>"}` unchanged, fetch back | Replay with only the part's `Content-Type` (or the extension) changed, fetch back | `confirmed`: the retrieval serves the file with the unintended type; an accepted upload without a retrieval is `inconclusive` |
| An SVG is served inline on the app origin | Baseline: a `.txt` upload whose content is script-free SVG (`<svg xmlns="http://www.w3.org/2000/svg"><rect width="9" height="9"/></svg>`), fetched back. Control: replayed unchanged | Replay with only `filename` changed to `a.svg`, fetch back | `confirmed`: `image/svg+xml` or `text/html` inline, same origin, no `attachment`; `refuted`: download-only or another origin |
| The `filename` steers the storage path | Baseline: the stored path of `a.txt`. Control: `filename="b.txt"` lands beside it | Replay with only `filename="..%2fa.txt"`, then fetch one directory up | `confirmed`: the file is served from the parent directory |

**Escalate with**: script-free SVG vectors only, after the user's yes: `run {"do":"data_search","source":"xss","query":"svg","limit":10}`.
**Read more**: https://portswigger.net/web-security/file-upload · https://portswigger.net/research/scalable-vector-grief

## Path traversal
**Essence**
- A file name joined to a base directory reaches the filesystem; `../` walks out of it.
- Filters that strip `../` once, demand a prefix or an extension, or decode twice are each beaten differently.
- A front end that normalizes the URL path can hide or fake the effect; test inside a parameter.
- A soft error page with 200 is not a file; compare bytes.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| `<param>` is resolved on the real filesystem | Baseline: Send with the captured name (`<file>`). Control: Send with `nosuchdir/../<file>` | Send with `<existing dir>/../<file>` (or `./<file>`) | `confirmed`: the variant returns the baseline bytes while the control fails; equal control and variant means string handling, `inconclusive` |

**Escalate with**: one path the user approves, then, with the user's yes, `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["lfi"]}`. No traversal wordlists.
**Read more**: https://portswigger.net/web-security/file-path-traversal

## PDF export
**Essence**
- Server-side HTML-to-PDF renderers parse user fields as HTML, so markup renders and the renderer can be made to fetch URLs or local files.
- Libraries that write text into PDF objects without escaping let input add PDF objects or links.
- Readers disagree on the same PDF; read it the way the victim will.
- A PDF built in the browser (client-side library) is not server-side: check where the bytes come from.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The exporter renders field input as HTML | Baseline: export as is with `browser {"do":"page","profile_id":"<id>","cmds":["click <export-sel>","wait --download <abs-path>.pdf"]}`. Control: the field set to `test`, export again | The field set to `<b>test</b>`, export once, read the PDF text | `confirmed`: `test` appears bold with no tags; `refuted`: the tags print literally |

**Escalate with**: with the user's yes, a Collaborator link in the field shows a server-side fetch: `run {"do":"collaborator.create_client"}`, `run {"do":"collaborator.generate_payload","client_id":"<id>"}`, export once, then `run {"do":"collaborator.poll","client_id":"<id>"}`.
**Read more**: https://portswigger.net/research/portable-data-exfiltration · https://portswigger.net/research/fickle-pdfs-exploiting-browser-rendering-discrepancies

## Information disclosure
**Essence**
- Leaks hide in comments, verbose errors, debug pages, backup copies, version headers and served metadata.
- Unexpected input types trigger the errors; a generic error page is not a leak.
- A leak counts when it is sensitive or names the next test (framework, version, path, secret).

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A wrong-type value leaks a stack trace or version | Baseline: Send as captured. Control: Send with another valid value of the same type | Send with the value's type changed (`abc` for a number) | `confirmed`: the variant shows framework, version or path text absent from both others |

Read what is already captured first: `run {"do":"analyze.passive_intel","max_items":200,"host_filter":"<host>"}` and `run {"do":"analyze.response_body_search","pattern":"(?i)(stack ?trace|traceback|exception in)","max_results":20}`. A secret goes straight to `findings.add` per `evidence.md`.

**Escalate with**: `run {"do":"recon.fingerprint","url":"<url>"}` to name the stack the leak points at.
**Read more**: https://portswigger.net/web-security/information-disclosure/exploiting
