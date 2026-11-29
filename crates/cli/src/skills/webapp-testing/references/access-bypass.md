# Access bypass: getting past a 401 or 403

Class `access-bypass`: a route answers 401/403, and one changed method, header, path form or credential reaches the content
behind it. Gating, outcomes and tab names: `SKILL.md`. Take the refused request from
`run {"do":"proxy_history","count":20,"host":"<host>","status_code_range":"401-403","include_request":true}`.

## Technique families
Pick one family with the user, then one member of it as the variant.

| Family | What the one variant changes | Propose when |
|---|---|---|
| Verbs | `GET` to `HEAD`, `POST`, `PUT`, `PATCH`, `OPTIONS` or a WebDAV verb; an empty body with `Content-Length: 0` | Only one verb is refused, or `OPTIONS` lists others in `Allow` |
| Method overrides | `_method=` in query or form body, or `X-HTTP-Method-Override` / `X-HTTP-Method` / `X-Method-Override` | The stack is Rails, Spring, Express or Laravel, which honour overrides |
| Path-override headers | An open anchor path (`/`, `/robots.txt`) on the URL line, the refused path in `X-Original-URL`, `X-Rewrite-URL` or `X-Forwarded-Path` | A reverse proxy guards the path but the back end routes by header |
| Host, scheme, port overrides | `X-Forwarded-Host`, `X-Host`, a second `Host`; `X-Forwarded-Proto` / `X-Forwarded-Scheme`; `X-Forwarded-Port` | Virtual-host rules, HTTPS-only gates or port checks at the edge |
| IP-trust headers | `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `Client-IP`, `Forwarded: for=` set to `127.0.0.1` or a private address | The refusal says internal network, VPN or admin IP only |
| Path normalization | `;`, `..;`, `/.`, `%2e`, `//`, a trailing `/`, `?` or `#`, an added `.json`, a case change | The filter matches strings while Spring, Tomcat, NGINX or Apache map paths differently |
| Encodings | `%xx` for one path character, double encoding, Unicode look-alikes, a host or path in other case | A WAF or ACL compares the literal path |
| HTTP/1.0 without Host | Request line `HTTP/1.0` and no `Host` header | Edge rules are keyed on `Host` or SNI |
| Null or unsigned Authorization | `Authorization: Basic` or `Bearer` empty or `null`, or a JWT with `alg` set to `none` (`session-binding-tokens.md`) | The route answers 401 and a token gate sits in front |

Writing a file with `PUT` and redirect or URL-parser headers belong to `file-handling.md` and `route-parser.md`.

## Single comparison
**Essence**
- A refusal often comes from a front layer (proxy, WAF, framework filter) that reads the request one way while the handler
  behind it reads it another; the bypass lives in that gap.
- Raijin sends paths and headers exactly as written: no `../` folding, no case change, duplicate headers kept. Request bytes
  outside HTTP/1.1 (HTTP/1.0 without `Host`) go through `http_send_raw_bytes`.
- A path-override header sent on an anchor path brings back the anchor's own page; record the anchor's length so its 200
  is never read as a bypass.
- Status and length are leads only. The protected body, or the action taking effect, is the proof.

| Hypothesis | Baseline + control (Raijin) | One variant (Raijin) | Outcome rule |
|---|---|---|---|
| One member of a family gets past the refusal | Baseline, record status and length: `run {"do":"http_send_request","raw_request":"<refused request>","host":"<host>"}`; control, a harmless change such as an unused query parameter: `run {"do":"http_send_request","raw_request":"<refused request, ?raijin=1>","host":"<host>"}`; for path-override headers also the anchor: `run {"do":"http_send_request","raw_request":"<GET /robots.txt>","host":"<host>"}` | One change from the chosen family: `run {"do":"http_send_request","raw_request":"<refused request, one change>","host":"<host>"}` | `confirmed` when the body holds the protected content or the action applies; `refuted` on the same refusal, an anchor echo, a soft 404 or a login page; `inconclusive` when the control was not refused like the baseline |
| An HTTP/1.0 request without `Host` slips past the edge | Same baseline and control as above | `run {"do":"http_send_raw_bytes","host":"<host>","port":443,"use_tls":true,"raw_request":"<GET /restricted HTTP/1.0, no Host>"}` | Same rule; a connection reset or 400 is `inconclusive` |

- **Escalate with**: the family run below, after a signal and the user's yes.
- **Read more**: https://portswigger.net/web-security/access-control

## Family run after a signal
Only when the single variant showed a different status or length, and the user agreed to more requests:

1. Mark the one place that changes with `§` (a header line, a path segment, the method) and list that family's members.
2. Leave out the baseline and anchor lengths so only new answers remain:
   `run {"do":"http_fuzz","request":"<raw with § markers>","host":"<host>","payloads":["<...>"],"filter_length":["<baseline length>","<anchor length>"]}`.
3. Keep the run to one family. On 429 or a run of 5xx, stop and tell the user.

## Verify every 2xx/3xx by its body
- Group the hits by length; resend one per group once with `http_send_request` and read the body.
- `confirmed` only when the body exposes the protected resource or the privileged action takes effect.
- `refuted` when it is the anchor page, a soft 404, a login page or a redirect to login, whatever the status.
- Compare each kept hit with the refusal through
  `run {"do":"analyze.diff","item1":"<baseline response>","item2":"<variant response>","type":"response"}`, then keep the
  pair as `evidence.md` describes.
