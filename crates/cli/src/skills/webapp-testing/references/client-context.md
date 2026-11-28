# Client context

Test whether input reaches the victim's browser as markup or script: reflection contexts, rich-text JSON, client-side templates, DOM sinks and web messages, prototype pollution, CSP gaps and framing.

Gating, the baseline/control/variant split and the outcomes are defined in `SKILL.md`; keep each sent set as Repeater tabs per `evidence.md`. Calls every table below relies on:
- Capture: `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`
- Send: `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>","port":443,"use_tls":true}`
- Compare: `run {"do":"analyze.diff","item1":"<baseline response>","item2":"<variant response>","type":"response"}`

The canary is a fresh lowercase alphanumeric string (`rjn7q2x`), new for every hypothesis. Storing it in a comment, profile or draft changes data: ask first, and only on your own account.

## Reflection canary
**Essence**
- Each place the value lands is its own context: HTML text, a quoted attribute, a URL attribute, a script string, a template literal. Only the characters that close that context matter.
- Stored input has an entry point and a separate exit point, often on another page or for another role.
- Encoding that fits one context fails in another (HTML-encoded quotes inside a script string still break).
- A value in the response is a signal; the raw delimiter surviving in the same context is the evidence.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| `<param>` lands unencoded in an HTML, attribute or script context | Baseline: Send as captured. Control: Send with the canary as the value, then `run {"do":"analyze.find_reflected","request":"<control request>","response":"<control response>"}`, `run {"do":"proxy_history_search","pattern":"<canary>","search_in":"response"}` and `browser {"do":"page","profile_id":"<id>","cmd":"eval document.documentElement.outerHTML.includes('<canary>')"}`; note every context | Send with the canary plus the one character that closes that context (`"`, `'`, `<` or `\`) | `confirmed`: the character comes back raw in that context; `refuted`: encoded or stripped at every exit; no reflection is `inconclusive` for stored input until the exit page is read |

**Escalate with**: `run {"do":"data_search","source":"xss","context":"<context>","limit":10}` for vectors that fit the context, then `run {"do":"probe.injection","request":"<raw with FUZZ>","host":"<host>","classes":["xss"]}`.
**Read more**: https://portswigger.net/web-security/cross-site-scripting/contexts · https://portswigger.net/web-security/cross-site-scripting/stored

## Proof of execution
**Essence**
- Breaking the context is not running script; filters, sanitizers and CSP can still stop it.
- The payload is written by the user for this target; never take a lab walkthrough string.
- `alert()` is blocked in cross-origin frames and stalls automation; a console marker proves the same thing.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The context break runs script in the page origin | Baseline: `browser {"do":"page","profile_id":"<id>","cmds":["open <url>","console","errors"]}` shows no marker. Control: Send the user's payload HTML-encoded, reload the same cmds | Send the user's payload that calls `console.log('<canary>-ran')`, then the same cmds | `confirmed`: `console` lists the marker for the variant only; a CSP violation in `errors` with no marker is `refuted` for that payload |

**Escalate with**: `run {"do":"data_search","source":"xss","query":"<blocked character or tag>","no_interaction":true,"limit":10}`.
**Read more**: https://portswigger.net/research/alert-is-dead-long-live-print

## Structured JSON rich-text type confusion
**Essence**
- Editors such as ProseMirror or TipTap save a document as a JSON node tree and render each node from a spec.
- A renderer that treats an array as "build this element" turns a string attribute sent as an array into markup.
- Server checks often validate node type names, not the JSON type of each attribute.
- Test the page that renders the saved document, not the editor that sent it.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A string attribute sent as an array renders as an element | Baseline: Send the captured save of your own draft (`"title":"hello"`). Control: Send with another string (`"hello2"`) | Send with only that value's type changed to `["b",{},"hello"]`, then `browser {"do":"page","profile_id":"<id>","cmds":["open <draft-url>","eval document.querySelectorAll('b').length"]}` | `confirmed`: a new `b` element appears in the rendered draft; `refuted`: the save is rejected or the array shows as text |

**Escalate with**: `run {"do":"data_search","source":"xss","context":"<attribute>","limit":10}`, on your own draft only.
**Read more**: https://calif.io/research/prosemirror · https://calif.io/research/substack-xss

## Client-side template injection
**Essence**
- AngularJS (`ng-app`) and Vue (`data-v-app`) evaluate `{{ }}` in page text after load, so HTML encoding of `<` and `>` does not help.
- The proof is in the rendered DOM; the raw response still holds the braces.
- `49` already in the raw response means the server evaluated it: that is SSTI (`injection.md`).

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Input inside a template scope is evaluated | Baseline: `browser {"do":"page","profile_id":"<id>","cmds":["open <url>","eval !!document.querySelector('[ng-app],[data-v-app]')"]}`. Control: Send `7*7` without braces | Send `{{7*7}}` once, then `browser {"do":"page","profile_id":"<id>","cmd":"get text body"}` | `confirmed`: the rendered text shows `49` and the raw response shows the braces; `refuted`: braces rendered as text |

**Escalate with**: `run {"do":"data_search","source":"xss","query":"angularjs","limit":10}`.
**Read more**: https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection

## DOM sinks and web messages
**Essence**
- Script reads a source (URL, hash, referrer, storage, a web message) and writes it to a sink (`innerHTML`, `document.write`, `location`, `eval`, jQuery `$()`).
- A `message` listener that skips `event.origin`, or checks it with `indexOf`, takes data from any page.
- A sender posting secrets with target origin `*` leaks them to whoever frames it.
- Reading the handler is a lead; the canary reaching the sink from another origin is the evidence.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A URL or hash value reaches a sink | Baseline: `browser {"do":"page","profile_id":"<id>","cmds":["open <url>","eval document.body.innerHTML.includes('<canary>')"]}` is false. Control: the canary in an unused parameter | The canary in the parameter or `#hash` the script reads, same cmds | `confirmed`: the canary appears inside the sink's output; record source and sink |
| The message listener accepts any origin | Baseline: `run {"do":"analyze.response_body_search","pattern":"addEventListener\\(['\"]message","max_results":20}` and read the origin check. Control: the canary posted by the page itself | A local HTML file framing the page and posting the canary: `browser {"do":"page","profile_id":"<id>","cmds":["open file://<abs-path>.html","frame iframe","eval document.body.innerHTML.includes('<canary>')"]}` | `confirmed`: the framed page acts on the foreign message; `refuted`: the origin check rejects it |

**Escalate with**: `run {"do":"data_search","source":"xss","context":"<sink>","limit":10}`.
**Read more**: https://portswigger.net/web-security/dom-based/controlling-the-web-message-source · https://portswigger.net/research/detecting-web-message-misconfigurations-for-cross-domain-credential-theft

## Client-side prototype pollution
**Essence**
- URL query and hash parsers that merge keys into objects let `__proto__[x]` or `constructor[prototype][x]` add `x` to every object in the page.
- Pollution alone is the source; impact needs a gadget, a property a library reads into a sink.
- Check the property is absent first; a reload clears it.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The URL parser writes to `Object.prototype` | Baseline: `browser {"do":"page","profile_id":"<id>","cmds":["open <url>","eval Object.prototype.raijintest"]}` is undefined. Control: `open <url>?raijintest=polluted`, same eval | `browser {"do":"page","profile_id":"<id>","cmds":["open <url>?__proto__[raijintest]=polluted","eval Object.prototype.raijintest","reload"]}` | `confirmed`: the eval returns `polluted`; try the hash or dot form only as a new variant |

**Escalate with**: search the loaded scripts for a gadget property:
`run {"do":"analyze.response_body_search","pattern":"<property name>","max_results":20}`.
**Read more**: https://portswigger.net/web-security/prototype-pollution/client-side

## CSP
**Essence**
- `default-src` does not cover `form-action`, `base-uri` or `frame-ancestors`; a missing one is a real gap.
- `unsafe-inline`, a reused nonce or an allowlisted host serving JSONP or AngularJS weakens `script-src`.
- A value reflected into the header can add a directive (policy injection).
- With scripts blocked, an unclosed attribute can still carry the following markup out (dangling markup).
- A `-Report-Only` header enforces nothing.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| A parameter is reflected into the policy | Baseline: Send as captured and copy `Content-Security-Policy`. Control: another page, to see whether the policy is global | Send with `;<canary>` appended to the reflected value | `confirmed`: the header shows `<canary>` as its own directive; a directive gap is reported as the exact missing directive |

**Escalate with**: `run {"do":"data_search","source":"xss","query":"csp","limit":10}`.
**Read more**: https://portswigger.net/web-security/cross-site-scripting/content-security-policy · https://portswigger.net/web-security/cross-site-scripting/dangling-markup

## Clickjacking
**Essence**
- Matters only for a page with a state-changing click; `X-Frame-Options` or `frame-ancestors` prevents it.
- Frame-busting script fails inside a sandboxed frame; prefilled form values via URL make it worse.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The action page renders inside a foreign frame | Baseline: Send the action page and read both headers. Control: a local HTML framing a page that sends `X-Frame-Options` | `browser {"do":"page","profile_id":"<id>","cmds":["open file://<abs-path>.html","wait 2000","screenshot","frame iframe","get text body"]}` | `confirmed`: the screenshot shows the live controls inside the frame; `refuted`: a blank or refused frame |

**Escalate with**: nothing to send; record the screenshot path per `evidence.md`.
**Read more**: https://portswigger.net/web-security/clickjacking · https://portswigger.net/research/framing-without-iframes
