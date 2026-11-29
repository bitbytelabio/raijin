# Session binding: SAML, OAuth and JWT

The signed-token and delegated-login topics of class `session-binding`. The rules at the top of `session-binding.md` apply here too: gating and outcomes from `SKILL.md`, accounts A and B from `identities.md`, `<raw>` from `proxy_history`, own test accounts only.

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
