# Object boundary: GraphQL, business logic and races

More topics of class `object-boundary`. The rules at the top of `object-boundary.md` apply here too: gating, outcomes and tab names from `SKILL.md`, raw requests from `proxy_history`, A = higher privilege and B = lower, canaries from each identity's own data.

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
