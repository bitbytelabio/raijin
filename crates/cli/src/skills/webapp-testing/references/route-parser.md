# Route and parser

Class `route-parser`: two components (validator and fetcher, front end and back end, cache and origin) read
the same URL, header or byte stream differently. Test one hypothesis per the gating rules in `SKILL.md`.
Capture with `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`, compare with
`run {"do":"analyze.diff","item1":"<baseline response>","item2":"<variant response>","type":"response"}`.
Out-of-band steps use Collaborator: `run {"do":"collaborator.create_client"}`, then
`run {"do":"collaborator.generate_payload","client_id":"<id>"}` (more in `guide {"topic":"collaborator-oob"}`).

## Server-side request forgery
**Essence**
- A field holding a URL (webhook, image, stock or PDF source) makes the server fetch it with its own network
  position and credentials.
- Filters and fetchers often parse URLs differently: `@` credentials, `#` and `\`, IP written in decimal,
  octal or IPv6, Unicode that normalizes to ASCII. A redirect on an allowed host pivots past an allow-list.
- A blind fetch leaves no trace in the response; only a callback proves it. No callback on a host that
  blocks egress is `inconclusive`, never `refuted`.
- Never sweep internal ranges or cloud metadata; one approved URL per variant.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| In-band fetch of a URL field | `run {"do":"http_send_request","raw_request":"<raw with the original URL>"}`, `run {"do":"http_send_request","raw_request":"<raw with a missing path on the same host>"}` | `run {"do":"http_send_request","raw_request":"<raw with the URL the user approved>"}` | `confirmed` if that URL's content or status comes back, unlike the control |
| Blind fetch | `run {"do":"http_send_request","raw_request":"<raw>"}` | `run {"do":"http_send_request","raw_request":"<raw with the Collaborator URL in the field>"}`, then `run {"do":"collaborator.poll","client_id":"<id>"}` | `confirmed` on an HTTP hit from the target; DNS only is a signal |

**Escalate with**: bypass vectors `run {"do":"data_payloads","source":"url","category":"domain_allow_list_bypass","attacker":"<collaborator host>","allowed":"<target host>"}`, sent with the user's yes as `run {"do":"http_fuzz","request":"<raw with § markers>","host":"<host>","payloads":["<...>"]}`; then `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["ssrf"]}`. **Read more**: https://portswigger.net/web-security/ssrf/blind, https://portswigger.net/research/introducing-the-url-validation-bypass-cheat-sheet

## Host header
**Essence**
- Apps build absolute links, reset emails and redirects from `Host` or an override (`X-Forwarded-Host`,
  `X-Host`, `Forwarded`); a front end may route by one and the back end trust another.
- An absolute URI in the request line, a duplicate `Host` or an odd port can split routing from the app's view.
- A reflected value is only interesting where a victim gets it: a cached page or an email (reset poisoning
  lives in `session-binding.md`). Use a cache buster on every probe so nothing cached changes.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Override header is reflected | `run {"do":"http_send_request","raw_request":"<raw with ?cb=<unique>>"}`, the same with `X-Raijin: canary.example` | `run {"do":"http_send_request","raw_request":"<raw with ?cb=<unique> and X-Forwarded-Host: canary.example>"}` | `confirmed` if `canary.example` lands in a link, script source or redirect and not with the control header |
| Routing follows Host | `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}`, the same with an unknown subdomain of the target as Host | `run {"do":"http_send_request","raw_request":"<raw with the Collaborator host as Host>","host":"<host>","port":443,"use_tls":true}`, then `run {"do":"collaborator.poll","client_id":"<id>"}` | `confirmed` on an HTTP hit whose source is the target, not Raijin; an error page alone is `refuted` |
| Request line beats Host | `run {"do":"http_send_request","raw_request":"<raw GET https://<host>/ with Host: <host>>","host":"<host>","port":443,"use_tls":true}` | `run {"do":"http_send_request","raw_request":"<raw GET https://<host>/ with Host: canary.example>","host":"<host>","port":443,"use_tls":true}` | `confirmed` if the app answers as the target and reflects or routes by the other value |

`host` pins the connection to the target: without it Raijin connects to whatever the raw `Host` names.

**Escalate with**: a reflection on a cacheable page, `run {"do":"probe.cache","url":"<url>","probe_headers":["X-Forwarded-Host","X-Host","Forwarded"]}`. Internal routing stops at the callback. **Read more**: https://portswigger.net/web-security/host-header/exploiting

## Web cache
**Essence**
- A cache stores a response under a key (usually method, host, path, query). Input outside the key that still
  changes the response is a poisoning lead; `Age`, `X-Cache` or `CF-Cache-Status` tell hit from miss.
- Learn how the key is built before any gadget: does the cache drop the port, the query, a parameter, or
  decode and normalize the path (`%2f`, `..`) differently from the origin?
- Deception: the cache thinks a path is static (`.css` suffix, `/static/` prefix, a file it knows) while the
  origin ignores the suffix after a delimiter (`;`, `.`, `%00`, `%23`) and serves a private page.
- Every probe gets its own cache buster; poisoning a URL other visitors load is never allowed.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Unkeyed header changes the page | `run {"do":"http_send_request","raw_request":"<raw GET /?cb=<unique1>>"}` sent twice (miss, then hit) | `run {"do":"http_send_request","raw_request":"<raw GET /?cb=<unique2> with X-Forwarded-Host: canary.example>"}`, then the same URL without the header | `confirmed` if the clean request is served the canary from cache |
| Static-looking path caches a private page | `run {"do":"http_send_request","raw_request":"<raw GET /my-account with your session>"}` | `run {"do":"http_send_request","raw_request":"<raw GET /my-account/raijin<unique>.css with your session>"}`, then the same path without cookies | `confirmed` if the cookie-less request returns your private data |
| Origin treats a character as a delimiter | `run {"do":"http_send_request","raw_request":"<raw GET /my-account>"}`, the same with `/my-accountraijin` | `run {"do":"http_send_request","raw_request":"<raw GET /my-account;raijin>"}` | `confirmed` (delimiter only) if `;raijin` matches the baseline while the control 404s; feed it to the row above |

**Escalate with**: `run {"do":"probe.cache","url":"<url>","headers":{"Cookie":"<your session>"}}` (own cache busters, stops on `baseline_changed` or `cache_buster_ignored`). **Read more**: https://portswigger.net/research/web-cache-entanglement, https://portswigger.net/research/gotta-cache-em-all, https://portswigger.net/web-security/web-cache-deception

## HTTP desync
**Essence**
- Front end and back end disagree on where a request ends (Content-Length against chunked, a header hidden
  from one of them, a length one side ignores, `Expect`); the leftover bytes prefix the next request.
- Hunt the parser discrepancy, not the attack: a header with a leading space or a near-miss name that gives a
  response neither the normal, the missing nor the renamed header gives shows one side sees it.
- An effect seen only when two requests share one socket is your own pipelining or a client-side desync, not
  server smuggling: prove server-side effects over separate connections.
- Never send anything that could leave a prefix on a back-end connection other users share.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Hidden header is seen by one side | `run {"do":"http_send_raw_bytes","host":"<host>","port":443,"use_tls":true,"raw_request":"<raw with Host>"}`, the same with `Xost` and with no Host | `run {"do":"http_send_raw_bytes","host":"<host>","port":443,"use_tls":true,"raw_request":"<raw with a space before Host>"}` | a unique response is a signal, `inconclusive` until escalated |
| Back end waits for bytes (CL.TE timing) | `run {"do":"http_send_raw_bytes","host":"<host>","port":443,"use_tls":true,"raw_request":"<chunked raw whose lengths agree>"}` | `run {"do":"http_send_raw_bytes","host":"<host>","port":443,"use_tls":true,"raw_request":"<chunked raw cut short by Content-Length>"}` | a delay that repeats while the control stays fast is a signal (`inconclusive`); try the TE.CL form only after this one stays fast, since it can strand bytes on a CL.TE chain |
| Endpoint ignores Content-Length (CL.0) | `run {"do":"http_send_pipeline","host":"<host>","port":443,"use_tls":true,"requests":[{"raw_request":"<POST to a static path with an empty body>"},{"raw_request":"<GET />"}]}` | `run {"do":"http_send_pipeline","host":"<host>","port":443,"use_tls":true,"requests":[{"raw_request":"<same POST whose body is GET /raijin-404>"},{"raw_request":"<GET />"}]}` | a 404 on request 2 is a CSD or pipelining signal; repeat with two `http_send_request` calls only with the user's yes |
| HTTP/2 front end passes CR/LF | `run {"do":"http_send_request","url":"<url>","http_mode":"HTTP_2","http2_headers":[{"name":"x-raijin","value":"a"}]}` | `run {"do":"http_send_request","url":"<url>","http_mode":"HTTP_2","http2_headers":[{"name":"x-raijin","value":"a\r\nx-raijin2: b"}]}` | rejected is `refuted`; accepted is a downgrade signal |

**Escalate with**: `run {"do":"turbo_docs.get_example","name":"desync-smuggler"}` (or `desync-h2-downgrade`), then `guide {"topic":"turbo-scripting"}`; run it only with the user's yes. **Read more**: https://portswigger.net/research/http1-must-die, https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling, https://portswigger.net/web-security/request-smuggling/finding
