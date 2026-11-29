# Several identities

Walk the app as two or more accounts at once, each in its own ShardBrowser profile on its own Burp proxy
listener, so every request in Proxy history says which account sent it. Access-control hypotheses start here.

## 1. Plan the identities
- Ask in chat which accounts and roles the user is authorized to use. Name them by privilege: A is the
  highest, B (and C, ...) the lower ones, and `none` is no session at all.
- Never ask for a password, token or one-time code through `ask_user`. The user signs in, or gives
  credentials in chat for this purpose.
- Never reuse one identity's session for another. If B cannot sign in, stop and tell the user.

## 2. One listener and one profile per identity
Check the listeners, then add one per signed-in identity, from 8081 up:
- `run {"do":"config.proxy_listeners_list"}`
- `run {"do":"config.proxy_listener_add","interface":"127.0.0.1:8081"}` (B gets 8082, C 8083)

Create a persistent profile per identity on its listener:
`browser {"do":"create_profile","name":"id-<identity>","proxy":"http://127.0.0.1:8081"}`

- Do not use `via_burp` here: it points every profile at the main listener, which loses the attribution, and
  it is refused together with `proxy`.
- With a remote Burp, bind the listener on an address the browser machine reaches and give the profile that
  address in `proxy` (`http://<burp host>:8081`).
- HTTPS needs Burp's CA trusted in each profile, as in set-up (`SKILL.md`).

## 3. Sign in
- Open the login page: `browser {"do":"page","profile_id":"<id>","cmd":"open <login url>"}`
- Hand the window over: `run {"do":"ask_user","message":"Sign in as <identity> in the ShardBrowser window id-<identity>, then confirm."}`.
  On `not_supported`, ask in chat.
- Or, when the user gave credentials for this, type them:
  `browser {"do":"human_fill","profile_id":"<id>","selector":"@e2","text":"<username>","clear":true}`
- Check the session: `browser {"do":"page","profile_id":"<id>","cmds":["get url","cookies"]}`

Each profile is its own browser with its own session, and they run side by side. Calls on one profile run
one after another; calls on different profiles can go in one batch:
`browser {"batch":[{"do":"page","profile_id":"<A id>","cmd":"open <url>"},{"do":"page","profile_id":"<B id>","cmd":"open <url>"}],"bail":false}`

## 4. Attribute traffic
Each history item reports `listener_port`; filter on it to see one identity's requests:
`run {"do":"proxy_history","count":50,"host":"<host>","listener_port":8081}`

## 5. Live replay while A browses
Let Burp replay what A does under the lower identities:
`run {"do":"autorize.set_rule","identities":[{"name":"<identity>","header_name":"Cookie","header_value":"<cookies>"},{"name":"none"}]}`

- Build B's `Cookie` value from `"cmd":"cookies"` in B's profile, as `name=value; name2=value2`. An app on
  bearer tokens: take the token from `"cmd":"storage local"` and use `"header_name":"Authorization"`.
- A level named `none` drops every credential header.
- Walk the journey as A, then read what was flagged: `run {"do":"autorize.list_matches"}`.
- By default only safe methods are replayed. Add `"include_mutating":true` only after the user says yes: each
  replay repeats the action once per identity.

## 6. Paired walk
1. Walk the same visible controls in every profile (`mapping.md`, steps 2 and 3), changing no id or
   parameter.
2. Note controls A sees that B does not, such as a hidden menu item or a disabled button.
3. List each identity's rows with its `listener_port` filter and pair them by method and path.
4. For pairs whose status or length differ, refetch both full responses: repeat that identity's filters
   with `start_index` set to the row's `index`:
   `run {"do":"proxy_history","start_index":12,"count":1,"host":"<host>","listener_port":8081,"include_response":true}`
5. Compare: `run {"do":"analyze.diff","item1":"<response A>","item2":"<response B>","type":"response"}`
6. Report at most 15 lines: the differing pairs, or `no difference`. Name each control B cannot see whose
   URL still answers B; it is a candidate for `signals.md`.

## 7. Targeted comparison
After the user picks a hypothesis (gating in `SKILL.md`), these tools take the sessions gathered above.
`object-boundary.md` and `object-boundary-logic.md` say when to run each.

| Question | Call |
|---|---|
| One request under every identity | `run {"do":"auth_diff","request":"<raw>","host":"<host>","auth_levels":[{"name":"A","header_name":"Cookie","header_value":"<A cookies>"},{"name":"B","header_name":"Cookie","header_value":"<B cookies>"},{"name":"none"}]}` |
| Many requests under every identity | `run {"do":"probe.access_control","requests":[{"raw_request":"<raw>","host":"<host>"}],"identities":[{"name":"B","header_name":"Cookie","header_value":"<B cookies>"},{"name":"none"}]}` |
| A's object read by B | `run {"do":"probe.idor","request":"<raw>","host":"<host>","identities":[{"name":"A","header_name":"Cookie","header_value":"<A cookies>","object_id":"<A object id>","canary":"<A canary>"},{"name":"B","header_name":"Cookie","header_value":"<B cookies>","object_id":"<B object id>","canary":"<B canary>"}]}` |

Take `object_id` and `canary` from each profile's own pages: an id that identity owns and a string only its
own data contains. Never enumerate other users' ids.

## 8. Clean up
- `run {"do":"autorize.remove_rule","rule_id":"<rule id>"}`
- `browser {"do":"stop_profile","id":"<id>"}` for every identity profile
- `run {"do":"config.proxy_listener_remove","interface":"127.0.0.1:8081"}` for every listener you added
