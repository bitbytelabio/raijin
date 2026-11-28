# Session binding

Does each login step, token, cookie and cross-origin read stay tied to the user who earned it? Gating, outcomes and
baseline/control/variant follow `SKILL.md`; accounts A and B and their profiles come from `identities.md`. `<raw>` is
a request from `run {"do":"proxy_history","count":20,"host":"<host>","include_request":true}`; compare two answers with
`run {"do":"analyze.diff","item1":"<response 1>","item2":"<response 2>","type":"response"}`. Own test accounts only: no
wordlists, no guessed ids, codes or passwords online, and a yes from the user before any request that changes data.

## Username enumeration
**Essence**
- Login, sign-up and reset forms may answer a real account differently: status, wording, one character, a redirect, or a slower password hash.
- Lockout leaks as well: only an account that exists gets locked.
- Proof is a difference that repeats between your own account and a made-up name with the same wrong password; tokens and dates do not count.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The login answer shows whether a name exists | Baseline: your name, wrong password, `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>"}`; control: the same request again, to measure the noise | The same request with only the username made up, then `analyze.diff` against the baseline | `confirmed`: a difference the control pair lacks, seen again on a repeat; timing without repeats: `inconclusive` |

- **Escalate with**: no probe, since a name list is brute force. Repeat the pair three times, then `evidence.md`.
- **Read more**: https://portswigger.net/web-security/authentication/password-based

## MFA step skip
**Essence**
- Many apps open a session after the password and only expect the browser to visit the code page next.
- Some check the code of the user named in a cookie or field (`verify=<user>`) instead of the user from step 1.
- What fools you: a 200 that is the code page again. Read the body for the account's own data.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Pages after MFA do not check that step 2 ran | Baseline: A's first post-MFA GET, `run {"do":"proxy_history","count":20,"host":"<host>","listener_port":8081,"include_request":true}`; control: it with no `Cookie`, must go to login | That GET with B's cookies, B stopped at the code prompt: `browser {"do":"page","profile_id":"<id>","cmd":"cookies"}` | `confirmed`: B's account page without B's code |
| The code is checked for a user named in the request | Baseline: A's step-2 request as captured; control: it with a wrong code, must be refused | A's step-1 session with only `verify` set to B, carrying B's current code from B's own mailbox | `confirmed`: a B session without B's password |

- **Escalate with**: `run {"do":"auth_diff","request":"<raw>","host":"<host>","auth_levels":[{"name":"full","header_name":"Cookie","header_value":"<A cookies>"},{"name":"step1","header_name":"Cookie","header_value":"<B cookies>"}]}` over the other post-MFA pages.
- **Read more**: https://portswigger.net/web-security/authentication/multi-factor

## Stay-logged-in cookie
**Essence**
- A remember-me cookie sometimes packs the username, a fast hash of the password or a timestamp under base64 or hex.
- If it can be rebuilt offline it is a credential that never expires and skips the form.
- Proof is structural: two of your accounts decode to the same layout with only their own fields changed. Never guess cookies for others.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The cookie is built from predictable user data | Baseline: `run {"do":"util.decode_smart","data":"<cookie A>"}`; control: B's cookie decoded the same way | Ask the user to hash A's own password on their machine (never send a password through a tool) and compare that hash with the decoded part; the user part should differ between A and B in exactly the username | `confirmed`: A's cookie equals a rebuild from A's own data; random bytes: `refuted` |

- **Escalate with**: send the rebuilt A cookie once with `http_send_request` on A's own account; accepted means the server trusts the formula.
- **Read more**: https://portswigger.net/web-security/authentication/other-mechanisms

## Password-reset Host poisoning
**Essence**
- The reset mail link is often built from `Host` or a forwarding header such as `X-Forwarded-Host`.
- If that host can be chosen, the victim's click hands the reset token to it.
- Proof is the mail for your own account pointing at your Collaborator host. A front end that drops the header leaves the link as it was.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The reset link takes its host from `X-Forwarded-Host` | Baseline: your reset request as captured, read the link in the mail; control: it with `X-Forwarded-Host` set to the real host | `run {"do":"collaborator.create_client"}`, `run {"do":"collaborator.generate_payload","client_id":"<id>"}`, one `http_send_request` with the header set to the payload, then `run {"do":"collaborator.poll","client_id":"<id>"}` | `confirmed`: the link names the payload host; no mail: `inconclusive` |

- **Escalate with**: one header per hypothesis: `Host`, `X-Host`, `Forwarded`, or a second `Host` line through `run {"do":"http_send_raw_bytes","host":"<host>","raw_request":"<raw>"}`.
- **Read more**: https://portswigger.net/web-security/authentication/other-mechanisms

## SAML
**Essence**
- The signature check and the code that reads `NameID` often use different parsers or lookups; anything that makes them see different nodes logs you in as someone else.
- Simple forms: an unsigned response accepted, a key from `<KeyInfo>` trusted over the IdP certificate, a second unsigned assertion.
- Parser forms: a comment splitting `NameID`, colliding attribute names or namespaces, and parse-serialize-parse round trips.
- A replay of the unchanged response may fail on its own (one-time IDs): then any refusal is `inconclusive`.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The SP accepts a response without a signature | Baseline: `run {"do":"proxy_history_search","pattern":"SAMLResponse=","search_in":"request","include_request":true}`, decode with `run {"do":"util.url_decode","data":"<value>"}` then `run {"do":"util.base64_decode","data":"<value>"}`; control: replay it unchanged | Remove `<ds:Signature>`, re-encode with `run {"do":"util.base64_encode","data":"<xml>"}` and `util.url_encode`, send once | `confirmed`: a session for your user; refused while the control worked: `refuted` |
| Verifier and reader see different `NameID` text | Same baseline and control | One comment inside your own `NameID` so the text before it names your second test user | `confirmed`: logged in as the second user |

- **Escalate with**: no probe; each further form (`<KeyInfo>` key, wrapping, namespace collision) is a new hypothesis the user picks.
- **Read more**: https://portswigger.net/research/the-fragile-lock, https://portswigger.net/research/saml-roulette-the-hacker-always-wins

## OAuth
**Essence**
- `state` ties the callback to the browser that started the flow; without it, a stranger's provider account can be linked to your session.
- `redirect_uri` checks that accept extra paths, `../`, extra parameters or subdomains send the code or token elsewhere.
- In the implicit flow the client may trust the email the browser posts, not the owner of the token.
- `/.well-known/openid-configuration` may show dynamic registration, whose URLs (`logo_uri`, `request_uri`) the provider fetches.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| `state` is missing or constant | `run {"do":"proxy_history_search","pattern":"[?&]state=","search_in":"url"}` over two logins of A | Hold A's callback: `browser {"do":"page","profile_id":"<id>","cmd":"network route <callback url> --abort"}`, take its URL from `network requests`, open it once in B's profile with `"cmd":"open <url>"` | `confirmed`: B's session is linked to A's provider account |
| `redirect_uri` is loosely matched | Baseline: the authorization request as captured; control: it sent again | One `http_send_request` with only `redirect_uri` changed to a path variant on the allowed origin | `confirmed`: the code goes to the changed URI |
| The implicit client trusts the posted email | Baseline: A's post-login POST (email, token); control: it sent again | The same POST with only the email set to B's | `confirmed`: a B session with A's token |
| Dynamic registration fetches URLs | `run {"do":"http_send_request","url":"https://<idp>/.well-known/openid-configuration"}` names `registration_endpoint` | With the user's yes, one registration whose `logo_uri` is a Collaborator payload, then `collaborator.poll` | `confirmed`: an HTTP hit from the provider |

- **Escalate with**: `request_uri` set to a Collaborator payload, one request, then `run {"do":"collaborator.poll","client_id":"<id>"}`.
- **Read more**: https://portswigger.net/web-security/oauth, https://portswigger.net/research/hidden-oauth-attack-vectors

## JWT
**Essence**
- Breaks happen when the key is not the server's choice: no check, `alg: none`, a weak HMAC secret, a key named by `jwk`/`jku`/`kid`, or the RS256 public key reused as an HS256 secret.
- Proof: one claim changed on your own token is accepted with an invalid signature or one made with your key.
- The control (same claim, broken signature) must be refused; and if the request works without the token at all, the token was never checked.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| Unsigned tokens pass | Baseline: `run {"do":"util.jwt_decode","token":"<jwt>"}`, request sent as is; control: its signature's last character changed, must be refused | `run {"do":"probe.jwt","mode":"forge_none","token":"<jwt>"}`, one token sent with `http_send_request` | `confirmed`: the baseline's answer while the control is refused |
| The header picks the key | Same | `run {"do":"probe.jwt","mode":"embed_jwk","token":"<jwt>","key_id":"<id>"}`, or `run {"do":"probe.jwt","mode":"alg_confusion","token":"<jwt>","public_key":"<pem or jwk>"}` | Same rule |

- **Escalate with**: offline `run {"do":"probe.jwt","mode":"crack","token":"<jwt>"}`, then `run {"do":"probe.jwt","mode":"sign","token":"<jwt>","secret":"<secret>","payload_overrides":{"sub":"<your B id>"}}`; keys from `run {"do":"jwt_keys.generate","kty":"RSA","size":2048}` for `header_url`.
- **Read more**: https://portswigger.net/web-security/jwt, https://portswigger.net/web-security/jwt/algorithm-confusion

## CSRF
**Essence**
- Preconditions, all yes or stop: an action worth forging, a session carried only by cookies, no value an outsider cannot know.
- Token checks fail when a missing token passes, only POST is checked, any session's token works, or the token is tied to a cookie an outsider can set.
- `SameSite=Lax` still sends cookies on top-level GETs (and `_method` overrides); a sibling subdomain is same-site, so Lax and Strict do not block it.
- A `Referer` check often passes when the header is absent or only contains the domain somewhere.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The action does not enforce its token | Baseline: A's action as captured, sent with `http_send_request`; control: the token set to garbage, must be refused | One of: token removed, POST switched to GET, or B's token in A's request | `confirmed`: A's state changes (read back) while the control was refused |
| A cross-site page can trigger it | Read `SameSite` on the session cookie: `run {"do":"proxy_history_search","pattern":"(?i)set-cookie:.*samesite","search_in":"response"}` | Write a local HTML page that submits the action, open it once in A's profile: `browser {"do":"page","profile_id":"<id>","cmd":"open file://<abs path>.html"}` | `confirmed`: the change happened; the file page counts as cross-site |

- **Escalate with**: delivery from a sibling subdomain only when it is in scope and the user says yes.
- **Read more**: https://portswigger.net/web-security/csrf/bypassing-token-validation, https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions, https://blog.calif.io/p/argo-cd-csrf

## Cookie prefix and sandwich
**Essence**
- Browsers guard `__Host-`/`__Secure-` names, but some servers strip Unicode whitespace from names or switch to old parsing on `$Version=1`, so an unguarded cookie arrives under the guarded name.
- Old parsing lets a quoted value run across later cookies: a reflected cookie can then carry an `HttpOnly` value, and WAFs that ignore quotes miss what is inside.
- Proof needs the server to show what it read: a reflection or a changed session state.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The server trims names into a prefixed cookie | Baseline: your request with its `__Host-` cookie; control: an extra unrelated cookie added | One `Cookie` header with whitespace before a second copy of the prefixed name: `run {"do":"http_send_raw_bytes","host":"<host>","raw_request":"<raw>"}` | `confirmed`: the server uses the second copy's value |
| A reflected cookie swallows an `HttpOnly` one | Baseline: the page reflecting a cookie; control: it with that cookie's value changed | One `Cookie` header starting with `$Version=1` that opens a quote before your `HttpOnly` cookie and closes it after | `confirmed`: the reflection holds the `HttpOnly` value |

- **Escalate with**: none here; setting such cookies in a victim's browser needs a sibling host or script, a new hypothesis.
- **Read more**: https://portswigger.net/research/cookie-chaos-how-to-bypass-host-and-secure-cookie-prefixes, https://portswigger.net/research/stealing-httponly-cookies-with-the-cookie-sandwich-technique

## CORS
**Essence**
- Another site can read an authenticated answer only when `Access-Control-Allow-Origin` names its origin and `Access-Control-Allow-Credentials` is `true`.
- Faulty lists echo any origin, allow `null` (sandboxed frames, local files), match by prefix, suffix or an unescaped dot, or trust http:// and every subdomain.
- An echoed origin without `Vary: Origin` lets caches mix answers. `*` never carries credentials.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The API echoes a foreign origin with credentials | Baseline: an endpoint returning A's data, as captured; control: `Origin` set to the site's own origin | `run {"do":"http_send_request","raw_request":"<raw>","host":"<host>"}` with only `Origin: https://attacker.example` (then `null`, prefix, suffix, one per hypothesis) | `confirmed`: that exact origin echoed and credentials `true` |

- **Escalate with**: `run {"do":"probe.cors","url":"<url>"}`.
- **Read more**: https://portswigger.net/web-security/cors, https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties

## WebSockets
**Essence**
- The handshake is a GET with cookies; with no `Origin` check and no unguessable token, any site can open the socket as the user and read the replies.
- Messages after the upgrade carry the same id, injection and race bugs as HTTP, often with fewer checks.
- A 101 alone is a signal; proof is private data in the frames that follow. A socket URL taken from the DOM is `client-context.md`.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| The handshake trusts any origin | Read the handshake for tokens: `run {"do":"websocket.history","host":"<host>","count":20}`; control: `run {"do":"websocket.create","url":"<wss url>","headers":{"Origin":"<site origin>","Cookie":"<A cookies>"}}` | The same with `"Origin":"https://attacker.example"`, then `run {"do":"websocket.get_messages","connection_id":"<id>"}` | `confirmed`: 101 and A's private frames |
| A message field is not authorized | Baseline: one client message from `websocket.history`; control: it resent unchanged on your own connection | `run {"do":"websocket.send_text","connection_id":"<id>","message":"<message with one field changed>"}` | `confirmed`: the reply shows the predicted effect |

- **Escalate with**: with the user's yes, `run {"do":"websocket.fuzz","connection_id":"<id>","template":"<message with FUZZ>","payloads":["<...>"]}`.
- **Read more**: https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking, https://portswigger.net/research/websocket-turbo-intruder-unearthing-the-websocket-goldmine
