# Map one journey

Use the app the way a user does, in a ShardBrowser profile that goes through Burp, and note what each page
gives away. Mapping sends nothing a normal user would not send; its output is a list of observed signals.

## 1. Name the journey
- Name it `WF-<nn> <flow>`, after what the user does (`WF-01 checkout`, `WF-02 profile edit`). Never put a
  vulnerability class in the name: the name describes the flow, the hypotheses come later.
- Visit at most 8 pages, all on the target origin. The profile id `<id>` comes from set-up (`SKILL.md`), or
  from `identities.md` with several accounts.

## 2. Record each page
Read the page in one call, without typing into it:
`browser {"do":"page","profile_id":"<id>","cmds":["get url","get text body","snapshot -i","cookies","storage local"]}`

| Output | Look for |
|---|---|
| `get text body` | other users' names or emails, prices and roles, admin wording, stack traces, version strings |
| `snapshot -i` | buttons, forms and inputs with their `@eN` refs, used to move on |
| `cookies` | session cookie names, `SameSite`, `HttpOnly`, a parent-domain `Domain` |
| `storage local` | tokens (`eyJ...` is a JWT), user ids, feature flags, cached API answers |

Same-origin links on the page:
`browser {"do":"page","profile_id":"<id>","cmd":"eval [...document.links].map(a => a.href).filter(h => h.startsWith(location.origin))"}`

On each key page, run this read-only snippet once. Put it on one line after `eval ` in
`browser {"do":"page","profile_id":"<id>","cmd":"eval <snippet>"}`; never dump the whole HTML.

```js
(() => {
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  const comments = [];
  while (walker.nextNode() && comments.length < 10) comments.push(walker.currentNode.data.trim().slice(0, 100));
  return {
    comments,
    hidden: [...document.querySelectorAll('input[type=hidden]')].map(e => e.name + '=' + e.value.slice(0, 40)),
    forms: [...document.forms].map(f => f.method.toUpperCase() + ' ' + (f.getAttribute('action') || location.pathname)),
    frameworks: ['[ng-app]', '[ng-version]', '[data-v-app]', '#__next', '.ProseMirror'].filter(s => document.querySelector(s)),
  };
})()
```

## 3. Move along the journey
Use only what the page shows, with refs from the last `snapshot -i`:
- Click: `browser {"do":"human_click","profile_id":"<id>","selector":"@e3"}`
- Type into a field: `browser {"do":"human_fill","profile_id":"<id>","selector":"@e5","text":"<text>","clear":true}`
- Follow a collected link: `browser {"do":"page","profile_id":"<id>","cmd":"open <url>"}`

Page commands return at once. When content loads late, wait for it before reading:
`browser {"do":"page","profile_id":"<id>","cmd":"wait <selector>"}`. Type ordinary values only: no
payloads while mapping.

## 4. Read the network
Capture starts when Raijin attaches to the profile; there is nothing to switch on.
- Every document and XHR/fetch with status and URL:
  `browser {"do":"page","profile_id":"<id>","cmd":"network requests --full"}`
- One request with its body: `browser {"do":"page","profile_id":"<id>","cmd":"network request <request id>"}`

Note API routes the page calls, the 401/403/5xx answers and any call to another host.

## 5. Blockers and failures
- A login, MFA or CAPTCHA screen: hand the window to the user,
  `run {"do":"ask_user","message":"Sign in as <identity> in the ShardBrowser window <profile>, then confirm."}`,
  then read the page again (step 2). On `not_supported`, ask the same in chat.
- A call that fails twice, or a page that lands off the origin: stop and report the URL and the error.

## 6. Correlate with Burp
Send these read-only calls together as one `run` batch with `"bail":false`; none of them sends traffic to
the target:
- Recent traffic: `run {"do":"proxy_history","count":50,"host":"<host>"}`
- Errors and refusals: `run {"do":"proxy_history","count":20,"host":"<host>","status_code_range":"400-"}`
- Secrets and tokens in what was seen: `run {"do":"graph_secrets","host":"<host>"}`
- Endpoints named in JavaScript but never requested: `run {"do":"graph_endpoints","host":"<host>","state":"discovered","source":"js"}`
- When a `ws://` or `wss://` URL showed up: `run {"do":"websocket.history","count":20,"host":"<host>"}`

## 7. Spot what stands out
Most responses of an app look alike; the useful ones differ on an attribute that is otherwise stable.
Compare each row with its neighbours rather than reading them one by one.

| Odd behaviour | Why it matters |
|---|---|
| A status code seen once on the journey | an error path or a forgotten handler |
| A 3xx carrying a large body | the page kept rendering after the redirect, often protected content |
| JSON served as `text/html`, or with no content type | the browser may render it as a page |
| `Age`, `X-Cache`, `CF-Cache-Status`, `Vary` | a cache sits in front: keys and what it stores matter |
| A missing or loose CSP, no `frame-ancestors` | client-side classes become reachable |
| A route `graph_endpoints` lists as `discovered` from `js` (the UI never called it) | hidden or role-gated functionality |
| A declared `Content-Length` that does not match the body, or an odd header name | middleware that rewrites responses |

To keep such rows visible in Burp, get the filter format with `run {"do":"bambda.templates"}` and add a
Proxy view filter with `run {"do":"bambda.import","script":"<lambda body>","name":"<journey> anomalies"}`.

## 8. Hand over
Pass the observations to `signals.md`, which turns them into at most 5 candidates. When the journey showed
no disclosure, no anomaly and no signal, say `no disclosure on this journey` and stop.

## Not while mapping
No probing: no `probe.*`, `recon.content_discovery`, `recon.param_mine`, `http_fuzz` or Burp Scanner, and no
`http_send_request` to fill Proxy history. Those come after the user picks a hypothesis.
