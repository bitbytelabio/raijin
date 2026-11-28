# From signals to candidates

Read the journey's notes against the table below and turn only what you actually saw into candidates. The
user picks; nothing here is sent before that, except the read-only first calls marked as such.

## Rules
- A row counts only when the journey showed it (a page, a request, a header, a stored value). No row from
  guesswork about the stack.
- At most 5 candidates, one line each:
  `candidate: <hypothesis sentence> (class: <class>, first call: <inline call>)`.
- Then let the user choose: `run {"do":"ask_user","message":"Pick the hypothesis to test next","choices":["<...>"]}`
  with one short label per candidate (`H1 role list readable by user`, ...). On `not_supported`, ask in chat.
- Nothing observed: say `no disclosure on this journey` and stop.
- The first call reads or replays the baseline; the variant comes from the class file after the pick.

## Signal table

| You saw | Candidate hypothesis | Class | First call |
|---|---|---|---|
| Login bounces through an SSO, SAML or OAuth provider and back | The returned assertion or code is not tied to the right user, client or session (signature, audience, `state`, `redirect_uri`) | `session-binding` | `run {"do":"proxy_history_search","pattern":"redirect_uri=","search_in":"both"}` (SAML: pattern `SAMLResponse`) |
| A page lists other users with emails or roles | A lower role, or no session at all, can read that list, and it names targets such as admins | `object-boundary` | `run {"do":"auth_diff","request":"<raw>","host":"<host>","auth_levels":["<...>"]}` |
| A setup, install or connection-test endpoint answers without login | A value from the request (a connection string, a URL, a path, a class name) is used as is by an endpoint nobody guarded | `object-boundary` (`route-parser` when the value is a URL) | `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}` |
| The session cookie is scoped to a parent domain shared with another site you reach | A state-changing request can be forged from the sibling site, since same-site cookies still ride along | `session-binding` | `run {"do":"proxy_history_search","pattern":"Set-Cookie:.*Domain=","search_in":"response"}` |
| Your input comes back inside structured data (rich-text JSON, a node tree) rather than as plain text | The renderer trusts the JSON type of a value; an array or object where a string belongs renders markup | `client-context` | `run {"do":"proxy_history_search","pattern":"<canary>","search_in":"response"}` |
| A linked route or XHR answers 401 or 403 | The block sits in a front layer and a method, header or path spelling gets past it | `access-bypass` | `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}` |
| A JWT (`eyJ...`) in a header, cookie or local storage | The server accepts a token it should reject (no signature, `alg` swap, attacker key in the header) | `session-binding` | `run {"do":"util.jwt_decode","token":"<jwt>"}` |
| `/graphql`, or a REST API returning more fields than the UI shows | The schema is open to introspection, or the API binds fields the UI never sends (mass assignment, parameter pollution) | `object-boundary` | `run {"do":"probe.graphql","url":"<url>","mode":"probe"}` (REST: replay the GET with `http_send_request`) |
| A one-time action (coupon, invite, transfer) or a multi-step state change | Two requests in the same instant both pass the check, or a step can be skipped | `object-boundary` | `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}` |
| Cache headers (`Age`, `X-Cache`, `CF-Cache-Status`, `Vary`) | The cache key misses an input that changes the page, or stores a private page under a static-looking path | `route-parser` | `run {"do":"http_send_request","url":"https://<host>/<path>?cb=<unique>","method":"GET"}` |
| A WebSocket upgrade (101) or a `message` event listener | The handshake rests on cookies alone, or the listener trusts any sender's origin | `session-binding` / `client-context` | `run {"do":"websocket.history","count":20,"host":"<host>"}` |
| A file upload or a server-made PDF export | Uploaded content is served inline on the origin, the file name walks paths, or the PDF engine renders your HTML | `file-handling` | `run {"do":"proxy_history_search","pattern":"multipart/form-data","search_in":"request"}` |
| An XML, serialized-object or merged-JSON body, or an LLM chat box | The parser expands entities, merges `__proto__`, evaluates a template, or the model reaches tools it should not | `injection` | `run {"do":"analyze.request","request":"<raw>"}` |
| `Access-Control-Allow-Origin` on authenticated responses | A foreign origin is reflected or trusted with credentials | `session-binding` | `run {"do":"http_send_request","url":"<url>","method":"GET","headers":{"Origin":"https://attacker.example"}}` |
| A parameter holding a URL or a redirect target | The server fetches it (SSRF) or redirects to it without a strict allow list | `route-parser` | `run {"do":"analyze.extract_params","request":"<raw>"}` |
| A field the server may fetch, mail or resolve (webhook, avatar or import URL, email address, HTML for a PDF, a Host it puts in links) with nothing visible in the response | The server makes an outbound DNS, HTTP or SMTP request with your value (blind SSRF, XXE, injection, link poisoning); proof is out of band | `route-parser` / `injection` | `run {"do":"collaborator.create_client"}`, then the OAST steps in `SKILL.md` |
| A stack trace, debug page or version header | The named component and version carry a known weakness worth one check | the class of that weakness | `run {"do":"recon.fingerprint","url":"<url>"}` |
| Endpoints found only in JavaScript | Routes the UI never calls skip the checks the UI routes have | `object-boundary` | `run {"do":"recon.js_endpoints","host_filter":"<host>"}` |
| A key, token or password in a response or a script | Not a hypothesis: the leak is the finding | none | `run {"do":"analyze.passive_intel","max_items":200,"host_filter":"<host>"}`, then `findings.add` |

A secret from `analyze.passive_intel` goes straight to
`run {"do":"findings.add","type":"<type>","url":"<url>","severity":"high","evidence":"<what you saw>"}` once
you have looked at it in context (a public test key is not a leak). In `evidence`, give where it was and a
redacted prefix, never the full value. Never use it against the target.

## Writing the hypothesis
- Name the request, the field and the effect: `the order id in GET /api/orders/<id> returns another
  account's order to user B`, not `IDOR somewhere`.
- One class per candidate. When a signal fits two classes, write two candidates and let the user choose.
- Keep the first call read-only or a plain replay of the captured request.

## Passive logged-in check (note only)
A page on another origin can tell whether the browser holds a session for the target: it loads an
authenticated-only resource (an avatar image, a script) as a sub-resource and watches which handler fires. While mapping, you may note the idea
for the CSRF or cross-origin leak candidates; do not run it as a test before the user picks it.

```html
<img src="https://target.example/account/avatar" onload="console.log('session')" onerror="console.log('no session')">
```

If both states fire the same handler, the check tells nothing: note it as `inconclusive`.
