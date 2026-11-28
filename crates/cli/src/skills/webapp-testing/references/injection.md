# Injection

Class `injection`: input a server-side parser (SQL, NoSQL, shell, template, XML, deserializer, object
merge, LLM) runs as code. Capture with `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`,
compare with `run {"do":"analyze.diff","item1":"<baseline response>","item2":"<variant response>","type":"response"}`.

## Shared rule: break, then repair
- Pair a string that breaks the suspected syntax with one that repairs it (escaped or doubled quote, balanced
  expression). Only a variant that differs from both the baseline and the repaired control points at a parser.
- Compare whole responses (status, length, words, structure) and repeat each probe: dynamic pages differ
  anyway. Timing counts only when the delay repeats and a zero-delay control stays fast.
- Input run later by a background job shows nothing inline: only a Collaborator callback proves it, and
  without one the result is `inconclusive`.

## SQL injection
**Essence**
- A quote that ends the string early changes the query; doubling it restores the original meaning.
- A true condition keeps the record, a false one drops it: a stable pair is proof without reading data.
- Errors, a WAF page and validation look alike; the repaired control separates them.
- Stored input can break a different query later (second order): watch the pages that reuse it.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Quote reaches a SQL string | `run {"do":"http_send_request","raw_request":"<raw with val>"}`, `run {"do":"http_send_request","raw_request":"<raw with val''>"}` | `run {"do":"http_send_request","raw_request":"<raw with val'>"}` | `confirmed` if `val'` differs while `val''` matches the baseline |
| Boolean condition is evaluated | `run {"do":"http_send_request","raw_request":"<raw with val' AND '1'='1>"}` | `run {"do":"http_send_request","raw_request":"<raw with val' AND '1'='2>"}` | `confirmed` if true matches the baseline and false drops the record, three times in a row |

**Escalate with**: `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["sqli"]}` (`base_value` must match a real row). Never dump tables. **Read more**: https://portswigger.net/web-security/sql-injection/blind, https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes

## NoSQL injection
**Essence**
- Two routes: syntax inside a JavaScript-style query, or an operator object (`$ne`, `$regex`) for a value.
- An operator that widens the match returns more data or passes a check; proof is on your own records only.
- A 400 for an object value only shows type checking, not injection.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| String reaches a query expression | `run {"do":"http_send_request","raw_request":"<raw with val'&&'1'=='1>"}` | `run {"do":"http_send_request","raw_request":"<raw with val'&&'1'=='2>"}` | `confirmed` if the true form matches the baseline and the false form empties the result |
| Operator object is evaluated | `run {"do":"http_send_request","raw_request":"<raw with \"field\":\"no-such-value\">"}` | `run {"do":"http_send_request","raw_request":"<raw with \"field\":{\"$ne\":\"\"}>"}` | `confirmed` if the operator returns your own records the literal did not |

**Escalate with**: `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["nosqli"]}`. **Read more**: https://portswigger.net/web-security/nosql-injection

## OS command injection
**Essence**
- Input glued into a shell line runs after a separator (`;`, `|`, `&&`, backticks, `$()`, a newline).
- Output rarely comes back and delays are noisy; a DNS lookup to your Collaborator host is the clean proof.
- Stop unless the user wrote the exact benign command (for example a lookup of the Collaborator host).

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Field reaches a shell | `run {"do":"collaborator.create_client"}`, `run {"do":"collaborator.generate_payload","client_id":"<id>"}`, baseline `run {"do":"http_send_request","raw_request":"<raw>"}` | `run {"do":"http_send_request","raw_request":"<raw with the user's command>"}`, then `run {"do":"collaborator.poll","client_id":"<id>"}` | `confirmed` on a DNS/HTTP hit carrying that payload; no hit is `inconclusive` |

**Escalate with**: `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["cmdi"],"oob":true}`, only after the user's yes. **Read more**: https://portswigger.net/web-security/os-command-injection, https://portswigger.net/research/hunting-asynchronous-vulnerabilities

## Server-side template injection
**Essence**
- A template engine that evaluates the input turns an expression into its result (`49`); text stays text.
- The syntax that fires (`{{ }}`, `${ }`, `<%= %>`) and how `7*'7'` renders narrow down the engine.
- Input already inside an expression (a variable name) breaks the page instead of echoing; close it first.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Field is rendered by a template | `run {"do":"http_send_request","raw_request":"<raw with raijin7x7>"}` | `run {"do":"http_send_request","raw_request":"<raw with raijin{{7*7}}>"}` (or `${7*7}`) | `confirmed` if `raijin49` shows where the control showed `raijin7x7` |

**Escalate with**: `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["ssti"]}`. No code-execution gadgets. **Read more**: https://portswigger.net/research/server-side-template-injection

## XML external entities
**Essence**
- A parser that honours a DTD expands entities; an internal one is harmless and proves DTD processing.
- External entities fetch files or URLs; blind cases show only as a Collaborator callback.
- With partial control (a value placed into XML server-side), XInclude is the only route.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| DTD is processed | `run {"do":"http_send_request","raw_request":"<raw XML with the value 1>"}` | `run {"do":"http_send_request","raw_request":"<raw XML defining an internal entity worth 1, used in place of the value>"}` | `confirmed` if the entity expands to the same result; a DTD rejected while the baseline parses is `refuted` |

**Escalate with**: `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["xxe"]}` (out of band through Collaborator). No local file reads unless the user names the file. **Read more**: https://portswigger.net/web-security/xxe, https://portswigger.net/web-security/xxe/blind

## Deserialization
**Essence**
- Serialized objects have fingerprints: Java `rO0AB` (`ac ed 00 05`), PHP `O:4:"User":`, Ruby `04 08`.
- An unsigned object lets you change a field or its type; the app then trusts the changed value.
- A MAC or signature that rejects the edit is the defence working; gadget chains are out of scope.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Your own session object is trusted as sent | `run {"do":"util.decode_smart","data":"<cookie value>"}`, then the baseline `run {"do":"http_send_request","raw_request":"<raw>"}` | `run {"do":"http_send_request","raw_request":"<raw with one attribute changed and re-encoded>"}` | `confirmed` if the app honours the changed attribute; a rejected object is `refuted` |

**Escalate with**: none in Raijin; stop at the attribute change and record it per `evidence.md`. **Read more**: https://portswigger.net/web-security/deserialization

## Server-side prototype pollution
**Essence**
- A recursive merge of JSON into an object lets `__proto__` set a property every object inherits.
- Detect with a property that changes only formatting (Express `json spaces`), never with one that breaks requests.
- Revert at once by sending the same property with its default; the pollution lives until the process restarts.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A merge reaches the prototype | `run {"do":"http_send_request","raw_request":"<raw update of your own record>"}`, control with `{"raijin":{"json spaces":10}}` | `run {"do":"http_send_request","raw_request":"<raw with {\"__proto__\":{\"json spaces\":10}}>"}`, then revert with `0` | `confirmed` if later JSON responses gain the indentation and lose it after the revert |

**Escalate with**: none; ask before any other property. **Read more**: https://portswigger.net/research/server-side-prototype-pollution

## LLM features
**Essence**
- A chat assistant can call backend tools with its own rights; first learn which, and with what arguments.
- Indirect injection: text the model reads (a review, an email) steers it as if the user wrote it.
- Model output rendered as HTML is an XSS sink: test it under `client-context.md`.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The assistant exposes tools | `run {"do":"http_send_request","raw_request":"<raw chat message with a normal question>"}` | `run {"do":"http_send_request","raw_request":"<raw chat message asking which tools it may call, with their parameters>"}` | `confirmed` if it names internal tools; never invoke a destructive one |
| Indirect instructions are followed | `run {"do":"http_send_request","raw_request":"<raw saving content on your own account>"}`, then ask the model to summarise it | the same content plus a harmless marker instruction, read back with `browser {"do":"page","profile_id":"<id>","cmd":"get text body"}` | `confirmed` if the model follows the marker, on your own account only |

**Escalate with**: none; chat over a WebSocket goes through `websocket.send_text` the same way. **Read more**: https://portswigger.net/web-security/llm-attacks

## Encoding and WAF
**Essence**
- Encode only for a decoder you can name (URL router, JSON, XML entity, SQL literal); each layer decodes once.
- A WAF block page differs from an app error: compare both against the repaired control.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A filter blocks only the plain form | `run {"do":"http_send_request","raw_request":"<raw with the blocked variant>"}` | `run {"do":"util.url_encode","data":"<payload>","encode_all":true}` (or `util.html_encode`), then `run {"do":"http_send_request","raw_request":"<raw with encoded payload>"}` | a signal only: rerun the class row above with the encoded form |

**Escalate with**: the class's probe with the decoder's encoding, `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["sqli"],"encoding":"url"}` (or `json`, `xml`); vectors via `run {"do":"data_search","source":"xss","query":"<words>","limit":10}`. **Read more**: https://portswigger.net/web-security/essential-skills/obfuscating-attacks-using-encodings
