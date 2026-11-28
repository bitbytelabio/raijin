# Object boundary: who may read or change which object

Class `object-boundary`: a request reaches an object, step or field its sender should not reach. Gating, outcomes and tab
names: `SKILL.md`. Raw requests: `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`; compare
variant and control: `run {"do":"analyze.diff","item1":"<control response>","item2":"<variant response>","type":"response"}`.
A = higher privilege, B = lower (`identities.md`). A canary is a string found only in its owner's data.

## Horizontal IDOR
**Essence**
- The server takes an id from the request (path, query, body, cookie, file name) and never asks whether the caller owns it.
- Proof is the other user's private data in your response, recognised by its canary, not a 200 or a bigger body.
- A public profile, a shared record or your own object echoed back under a foreign id looks like a hit and is not one.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A can read B's object by its id | Baseline A reads A's: `run {"do":"http_send_request","raw_request":"<A request, A id>","host":"<host>"}`; control B reads B's: `run {"do":"http_send_request","raw_request":"<B request, B id>","host":"<host>"}` | A's session, B's id only: `run {"do":"http_send_request","raw_request":"<A request, B id>","host":"<host>"}` | `confirmed` when B's canary is in A's response; `refuted` on a denial or A's own record; `inconclusive` when B's control failed |

- **Escalate with**: `run {"do":"probe.idor","request":"<A request, A id>","host":"<host>","identities":[{"name":"A","header_name":"Cookie","header_value":"<A cookies>","object_id":"<A id>","canary":"<A canary>"},{"name":"B","header_name":"Cookie","header_value":"<B cookies>","object_id":"<B id>","canary":"<B canary>"}]}`. **Read more**: https://portswigger.net/web-security/access-control/idor

## Admin or hidden URL
**Essence**
- A route is protected only by not being linked: a JS bundle, robots.txt or an admin menu tells you it exists.
- Proof is privileged content or a privileged action working for B or `none`, not the page shell loading.
- Single-page apps often serve the same HTML for every path; judge the API calls behind it, not the shell.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A route A uses answers B or nobody | One call, three levels (A = baseline, `none` = control, low = variant): `run {"do":"auth_diff","request":"<A request>","host":"<host>","auth_levels":[{"name":"A","header_name":"Cookie","header_value":"<A cookies>"},{"name":"low","header_name":"Cookie","header_value":"<B cookies>"},{"name":"none"}]}` | The `low` level of that call | `confirmed` when `low` gets A's data or action; `refuted` when `low` is denied like `none`; `inconclusive` when A's level fails |

- **Escalate with**: `run {"do":"recon.js_endpoints"}`, then `run {"do":"probe.access_control","requests":[{"raw_request":"<raw>","host":"<host>"}],"identities":[{"name":"low","header_name":"Cookie","header_value":"<B cookies>"},{"name":"none"}]}`. **Read more**: https://portswigger.net/web-security/access-control

## Method change and URL-override headers
**Essence**
- The role check is bound to one verb or to the URL line; the same handler answers another verb, or a GET form of a POST.
- A front end may check the URL line while the back end routes by `X-Original-URL` or `X-Rewrite-URL`; first prove the
  header is read at all (a made-up path in it turns `/` into a not-found).
- Proof is the action taking effect for B in a read-back, or restricted content; a 200 that is just the page at `/` is the
  anchor answering. A method change that writes data needs the user's yes, on a low-impact object you own.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| B can run A's action under another method | Baseline A: `run {"do":"http_send_request","raw_request":"<A POST request>","host":"<host>"}`; control B, same method: `run {"do":"http_send_request","raw_request":"<B POST request>","host":"<host>"}` (denied) | B, only the method changed: `run {"do":"http_send_request","raw_request":"<B request as GET, params in the query>","host":"<host>"}` | `confirmed` when a read-back shows the action applied; `refuted` when denied; `inconclusive` when B's control was not denied |
| The back end routes on `X-Original-URL` | Baseline `/`: `run {"do":"http_send_request","raw_request":"<GET / as B>","host":"<host>"}`; control: `run {"do":"http_send_request","raw_request":"<GET / as B, X-Original-URL: /raijin-nope>","host":"<host>"}` (a not-found means honoured) | `run {"do":"http_send_request","raw_request":"<GET / as B, X-Original-URL: restricted path>","host":"<host>"}` | `confirmed` when the restricted content returns; `refuted` when the control showed the header is ignored; `inconclusive` on any other mix |

- **Escalate with**: the verb, method-override and path-override families in `access-bypass.md`. **Read more**: https://portswigger.net/web-security/access-control

## Multi-step workflow
**Essence**
- The check sits on the first steps; the final confirmation trusts that earlier steps ran, or trusts `Referer`.
- Proof is the last step alone completing for B, seen in a read-back.
- Replaying a step that carries a one-time token from A's flow tests token reuse, not the gate; get B's own token.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The final step skips the role check | Baseline A walks it: `run {"do":"http_send_request_chain","steps":[{"raw_request":"<step 1>","host":"<host>"},{"raw_request":"<step 2>","host":"<host>"},{"raw_request":"<confirm>","host":"<host>"}]}`; control B sends step 1: `run {"do":"http_send_request","raw_request":"<B step 1>","host":"<host>"}` (denied) | B sends only the last step: `run {"do":"http_send_request","raw_request":"<B confirm>","host":"<host>"}` | `confirmed` when the action applies for B; `refuted` when denied; `inconclusive` when step 1 was not denied to B |

- **Escalate with**: `probe.access_control` over every step, as in Admin or hidden URL. **Read more**: https://portswigger.net/web-security/access-control

## Email-parser differential
**Essence**
- Access is granted by the domain after `@`, while the mail library decodes encoded-words, quotes, comments or punycode differently.
- One address can look like `@<trusted domain>` to the check yet deliver to a mailbox you control.
- Proof needs both halves: the app treats you as the trusted domain, and the mail reaches your Collaborator.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The domain check and mail delivery parse the address differently | Baseline: your normal address; control: a plain address at an untrusted domain (refused): `run {"do":"http_send_request","raw_request":"<signup, untrusted address>","host":"<host>"}`. Payload host: `run {"do":"collaborator.create_client"}`, `run {"do":"collaborator.generate_payload","client_id":"<id>"}` | One encoded-word address that decodes to your Collaborator host and ends in `@<trusted domain>`: `run {"do":"http_send_request","raw_request":"<signup, encoded address>","host":"<host>"}`, then `run {"do":"collaborator.poll","client_id":"<id>","type":"smtp"}` | `confirmed` when trusted-domain access and an SMTP interaction both appear; `refuted` when the address is refused; `inconclusive` with only one half |

- **Escalate with**: after the user's yes, a short list of encoded forms: `run {"do":"http_fuzz","request":"<signup with FUZZ as the address>","host":"<host>","payloads":["<...>"]}`. **Read more**: https://portswigger.net/research/splitting-the-email-atom

## Mass assignment
**Essence**
- Frameworks bind every JSON or form field to the model, including ones the form never shows (`role`, `isAdmin`, `discount`).
- Candidate names come from GET or OPTIONS responses, API docs or JS; an unknown name shows how the API treats extras.
- Proof is the value persisting on a later read, not the server echoing your body back.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The update binds a property it should not | Baseline: `run {"do":"http_send_request","raw_request":"<PATCH own object>","host":"<host>"}`; control, one made-up field: `run {"do":"http_send_request","raw_request":"<PATCH own object, raijin_x added>","host":"<host>"}` | With the user's yes, one disclosed field: `run {"do":"http_send_request","raw_request":"<PATCH own object, disclosed field added>","host":"<host>"}`, then re-read the object | `confirmed` when the read-back shows the field changed; `refuted` when it does not; `inconclusive` when the control errored differently |

- **Escalate with**: `run {"do":"recon.param_mine","url":"<url>","inject_in":"json_body","method":"PATCH","mode":"diff","candidates":["<...>"]}` on your own object. **Read more**: https://portswigger.net/web-security/api-testing

## Server-side parameter pollution
**Essence**
- The server pastes your value into a request to an internal API without encoding it.
- `%23` cuts the internal query, `%26` adds an internal parameter, `../` in a REST path segment moves to another route.
- A truncated value behaving like the clean one while a junk suffix fails is the tell; plain input rejection is not.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The value reaches an internal query unencoded | Baseline `name=<value>`: `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>"}`; control `name=<value>x`: `run {"do":"http_send_request","raw_request":"<raw, value plus x>","host":"<host>"}` | One of `<value>%23x`, `<value>%26x=1` or `<id>%2f..%2f<id>`: `run {"do":"http_send_request","raw_request":"<raw, one variant>","host":"<host>"}` | `confirmed` when the variant matches the baseline while the control differs; `refuted` when it matches the control; `inconclusive` otherwise |

- **Escalate with**: after the user's yes, internal names after `%26`: `run {"do":"http_fuzz","request":"<raw, value%26FUZZ=1>","host":"<host>","payloads":["<...>"]}`. **Read more**: https://portswigger.net/web-security/api-testing/server-side-parameter-pollution

## Unauthenticated setup endpoint
**Essence**
- Install, setup or validation APIs stay reachable after deployment, and a public properties call can leak the token they need.
- Some pre-auth controllers build objects from JSON config fields in the request.
- Prove processing with one benign validation; never send a class name or gadget chain.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A setup call runs without a session | Baseline, the public properties call: `run {"do":"http_send_request","raw_request":"<GET properties, no session>","host":"<host>"}`; control, bogus token: `run {"do":"http_send_request","raw_request":"<validate, wrong token>","host":"<host>"}` | With the user's yes, the leaked token and a harmless value: `run {"do":"http_send_request","raw_request":"<validate, leaked token>","host":"<host>"}` | `confirmed` when the answer shows the input was processed, unlike the control; `refuted` when both are refused alike; `inconclusive` otherwise |

- **Escalate with**: nothing further; record the version with `run {"do":"recon.fingerprint","url":"<url>"}`. **Read more**: https://calif.io/research/metabase-rce

## GraphQL
**Essence**
- One endpoint serves everything, so authorization must sit on each field and object, and often does not.
- Introspection off still leaks names through "Did you mean" suggestions; aliases put many operations in one request.
- A mutation accepted as `application/x-www-form-urlencoded` with a cookie session is a CSRF path.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A query reads B's object or a private field | Endpoint and schema: `run {"do":"probe.graphql","url":"<url>","mode":"probe"}`; baseline, own object: `run {"do":"http_send_request","raw_request":"<query, A id>","host":"<host>"}` | B's id or one private field: `run {"do":"http_send_request","raw_request":"<query, B id>","host":"<host>"}` | `confirmed` when B's canary is in `data`; `refuted` on an error or null; `inconclusive` when the baseline failed |
| A mutation runs as a form post | Baseline JSON mutation on your own account: `run {"do":"http_send_request","raw_request":"<JSON mutation>","host":"<host>"}` | Same mutation, form-encoded: `run {"do":"http_send_request","raw_request":"<form-encoded mutation>","host":"<host>"}` | `confirmed` when the read-back shows it applied; `refuted` when rejected |

- **Escalate with**: `run {"do":"probe.graphql","url":"<url>","mode":"poi_scan"}`; generate (never send) a batch: `run {"do":"probe.graphql","url":"<url>","mode":"batch_attack","template":"<query with $[INT:1:5]>","send":false}`. **Read more**: https://portswigger.net/web-security/graphql

## Business logic
**Essence**
- The server trusts values the client computed (price, quantity, discount) or assumes the user follows the steps in order.
- Negative, zero, huge or missing values hit branches nobody tested; a removed parameter may fail open.
- The UI showing a new total proves nothing: the server's own total at checkout does.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The server accepts a client value or a skipped step | Baseline, your cart: `run {"do":"http_send_request","raw_request":"<add to cart, qty 1>","host":"<host>"}`; control, a normal change: `run {"do":"http_send_request","raw_request":"<add to cart, qty 2>","host":"<host>"}` | One field or step: `run {"do":"http_send_request","raw_request":"<add to cart, qty -1>","host":"<host>"}`, then read the server total | `confirmed` when the server keeps the altered total or state; `refuted` when it rejects or recomputes; `inconclusive` otherwise |

- **Escalate with**: after the user's yes, boundary values on your own cart: `run {"do":"http_fuzz","request":"<add to cart, qty FUZZ>","host":"<host>","payloads":["0","-1","2147483648"]}`. **Read more**: https://portswigger.net/web-security/logic-flaws

## Race
**Essence**
- A check and the write it guards happen apart in time; requests landing together all pass the check (coupons, invites, limits).
- Single-packet sync (HTTP/2) or last-byte sync (HTTP/1.1) removes network jitter; deviations, not one success, are the clue.
- Per-session locks make same-session requests queue; hidden sub-states inside one request can collide too.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A one-time action succeeds twice together | Control, two in a row: `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>"}` twice | `run {"do":"http_race","request":"<raw>","host":"<host>","count":2,"sync":"single_packet"}`; HTTP/1.1: `run {"do":"http_race","request":"<raw>","host":"<host>","count":2,"sync":"last_byte"}` | `confirmed` when the action applies twice in parallel but once in sequence; no deviation is `inconclusive`, never `refuted` |

- **Escalate with**: more than 2 only with the user's yes: `run {"do":"http_race","request":"<raw>","host":"<host>","count":20,"sync":"single_packet"}`; two endpoints together: `guide {"topic":"turbo-scripting"}`. **Read more**: https://portswigger.net/web-security/race-conditions, https://portswigger.net/research/smashing-the-state-machine
