---
name: webapp-testing
description: Use when pentesting a web app end to end: map it in ShardBrowser through Burp, propose hypotheses, test the one picked with a baseline, a control and one variant, keep evidence.
---
# Web app testing

Walk an authorized web app in ShardBrowser with Burp in the middle, turn what you saw into a few hypotheses,
test the one the user picks with three requests, and leave the evidence in Burp.

## Phases

| Phase | What happens | Read |
|---|---|---|
| 1. Set up | Burp, scope, one browser profile, proxy gate | this file |
| 2. Map | Walk one journey, record pages and traffic | `mapping.md`; `identities.md` with two or more accounts |
| 3. Propose | Observed signals become at most 5 candidates; the user picks one | `signals.md` |
| 4. Test | Baseline, control, one variant; escalate only on a signal | the class file (table below) |
| 5. Record | Repeater tabs, Organizer, annotation, finding | `evidence.md` |

Class files: `object-boundary.md`, `access-bypass.md`, `session-binding.md`, `injection.md`,
`client-context.md`, `route-parser.md`, `file-handling.md`; `object-boundary-logic.md` and
`session-binding-tokens.md` hold the rest of those two classes. Open one with
`guide {"topic":"webapp-testing/references/<file>.md"}`.

## Set up
1. Burp: `run {"do":"burp_status"}`; when no project runs, `run {"do":"burp_up"}`.
2. Scope: `run {"do":"scope.check","url":"https://<host>/"}`, then `run {"do":"scope.include","url":"https://<host>"}`
   and `run {"do":"scope.exclude","url":"https://<host>/logout"}` for what must stay untouched. Given a scope CSV
   or list, read it and send all of its `scope.include` / `scope.exclude` calls in one batch.
3. Browser: `browser {"do":"health_check"}`, then one profile through Burp:
   `browser {"do":"create_temporary_profile","via_burp":true}`. Several accounts: `identities.md` instead.
4. HTTPS only works once the profile's browser trusts Burp's CA; a TLS error page means it does not yet.

## Proxy gate
Open the first page (`browser {"do":"page","profile_id":"<id>","cmd":"open https://<host>/"}`), then
`run {"do":"proxy_history","count":20,"host":"<host>"}` must list that GET. If it does not, stop and fix the
proxy path (profile proxy, listener, scope). Never send the request with `http_send_request` to make history
look right: that traffic lands in the site map, not Proxy history, and proves nothing about the browser.

## Gating and outcomes
Every class file uses these words in this sense.

| Term | Meaning |
|---|---|
| candidate | `candidate: <hypothesis sentence> (class: <class>, first call: <inline call>)` |
| class | `object-boundary`, `access-bypass`, `session-binding`, `injection`, `client-context`, `route-parser`, `file-handling` |
| prediction | One sentence, written before anything is sent: what the variant will do if the hypothesis holds |
| baseline | The captured request, unchanged |
| control | A harmless change that should not trigger the effect (proves the comparison works) |
| variant | The baseline with exactly one field changed |
| journey | `WF-<nn> <flow>`, e.g. `WF-03 checkout`; hypotheses in it are `H1`, `H2`, ... |

1. The user picks: `run {"do":"ask_user","message":"Pick the hypothesis to test next","choices":["<...>"]}`.
   On `not_supported`, list the candidates in chat and wait for the answer. Never test an unpicked one.
2. Write the prediction.
3. Take the raw request: `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`.
4. Send baseline, control and variant, one call each:
   `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}`. A long
   request can come from a file: `run {"do":"http_send_request","raw_request":{"$file":"<path>"},"host":"<host>","port":443,"use_tls":true}`.
5. Compare: `run {"do":"analyze.diff","item1":"<baseline response>","item2":"<variant response>","type":"response"}`,
   and the same for the control.
6. Only a signal there (a difference the control does not show) earns the class's probe, named under
   **Escalate with** in each class file.

| Outcome | When |
|---|---|
| `confirmed` | The predicted effect shows on an object you are authorized to touch, and baseline and control behave as expected |
| `refuted` | The run was valid (baseline and control behaved) and the effect did not appear |
| `inconclusive` | Anything else: an error, no usable control, an ambiguous answer. Never call it `refuted` |

A status code, a length, a timing or a reflection is a signal, not proof.

Hard limits:
- Never read or change another user's data; use the accounts you were given.
- Never brute-force ids, passwords or MFA codes. No RCE chains.
- Never poison a shared cache or touch a live response queue.
- A request that changes data (create, update, delete, pay, send) needs the user's yes first,
  e.g. `run {"do":"ask_user","message":"Send the variant? It changes <what> on <account>."}`.

## Out-of-band (OAST) with Collaborator
Many server-side bugs show nothing in the response: a blind SSRF, XXE, command or template injection, a
webhook or avatar URL the server fetches, an address it mails, a Host or `X-Forwarded-Host` it builds links
or DNS lookups from, a PDF renderer loading your HTML, an OAuth `request_uri`. For these the variant carries a
Burp Collaborator host and the proof is an interaction from the target (`guide {"topic":"collaborator-oob"}`).
1. `run {"do":"collaborator.create_client"}` once per journey; keep the `client_id`.
2. One payload per injection point: `run {"do":"collaborator.generate_payload","client_id":"<id>"}`; keep its
   `payload_id` and note which field it went into.
3. The control carries a host that is not yours to watch (or the original value); the variant puts the payload
   in exactly that one field. Send both with `http_send_request`.
4. Poll, wait a few seconds, poll again:
   `run {"do":"collaborator.poll","client_id":"<id>","payload_id":"<payload id>"}` (`since` the previous
   `next_since` for newer ones only).

| Interaction | Reads as |
|---|---|
| HTTP or SMTP from the target, tied to the variant's payload | signal; `confirmed` when it is what the hypothesis predicted (a fetch, a mail) |
| DNS only | the server resolved the name: a signal, not yet a fetch; say so in the outcome |
| Nothing after two polls | `inconclusive` (egress may be filtered), never `refuted` |
| An interaction from a browser, a mail scanner or a link preview | not the server: check the source IP and `User-Agent` before counting it |

`probe.injection` with `classes` such as `ssrf`, `xxe` or `cmdi` runs its own Collaborator checks and reports
late ones as `late_oob_interactions` on its next call. Record a confirmed interaction with the payload, the
field and the interaction in `findings.add` (see `evidence.md`).

## Long calls
On a client with MCP Tasks, scans, Turbo runs, probes, `http_fuzz`, content discovery and parameter mining
return a task instead of blocking; the client polls it, and cancelling the task stops the work. Any other call
still running after 5 seconds becomes a task too. Without Tasks the call simply waits.

## Pitfalls
- Never turn on `proxy_intercept`: the browser stalls on every request.
- Requests Raijin sends itself (`http_*`, probes) go to the site map, not Proxy history; look for them there.
- A result above the inline limit returns `saved_to` and a preview: parse that file, do not read it whole.
- Page commands do not wait: use `wait <selector>` after a click or `open`.
- Two signals in one variant prove nothing: change one field, keep the rest byte for byte.

## Done when
The picked hypothesis has an outcome, and it is recorded as `evidence.md` describes (Repeater tabs, Organizer,
annotation; a finding only when `confirmed`). Then offer the next candidate or close the journey.

## References
- `guide {"topic":"webapp-testing/references/mapping.md"}`: walk one journey and correlate its traffic.
- `guide {"topic":"webapp-testing/references/identities.md"}`: one listener and profile per account; compare roles.
- `guide {"topic":"webapp-testing/references/signals.md"}`: signal to candidate to class to first call.
- `guide {"topic":"webapp-testing/references/evidence.md"}`: keep the pairs, annotate, record findings, clean up.
- `guide {"topic":"webapp-testing/references/object-boundary.md"}`: IDOR, hidden URLs, method overrides, workflows, email parsers, mass assignment, parameter pollution, setup endpoints.
- `guide {"topic":"webapp-testing/references/object-boundary-logic.md"}`: GraphQL, business logic, races.
- `guide {"topic":"webapp-testing/references/access-bypass.md"}`: 401/403 bypass families.
- `guide {"topic":"webapp-testing/references/session-binding.md"}`: username enumeration, MFA, remember-me cookies, reset poisoning, CSRF, cookie prefixes, CORS, WebSockets.
- `guide {"topic":"webapp-testing/references/session-binding-tokens.md"}`: SAML, OAuth, JWT.
- `guide {"topic":"webapp-testing/references/injection.md"}`: SQL, NoSQL, SSTI, XXE, deserialization, prototype pollution, LLM.
- `guide {"topic":"webapp-testing/references/client-context.md"}`: XSS contexts, CSTI, DOM, postMessage, CSP, framing.
- `guide {"topic":"webapp-testing/references/route-parser.md"}`: SSRF, Host header, cache, desync.
- `guide {"topic":"webapp-testing/references/file-handling.md"}`: upload, path traversal, PDF export, disclosure.
- `guide {"topic":"collaborator-oob"}`: Collaborator clients, payloads and polling for the blind (OAST) variants.
