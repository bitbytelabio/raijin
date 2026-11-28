# Evidence

Leave every tested hypothesis in Burp, where the user can replay it, and state its outcome in chat. Burp holds
the state: Repeater tabs, Organizer items, Proxy annotations and `findings`. No notes file.

## 1. Repeater tabs for the exact requests
Open one tab per request you sent, named `<journey> H<n> baseline|control|variant`:

- `run {"do":"send_to_tool.repeater","request":"<raw>","host":"<host>","port":443,"use_tls":true,"tab_name":"WF-01 checkout H1 baseline"}`
- `run {"do":"send_to_tool.repeater","request":"<raw>","host":"<host>","port":443,"use_tls":true,"tab_name":"WF-01 checkout H1 control"}`
- `run {"do":"send_to_tool.repeater","request":"<raw>","host":"<host>","port":443,"use_tls":true,"tab_name":"WF-01 checkout H1 variant"}`

Use the requests exactly as sent (from your own `http_send_request` calls), not a cleaned-up copy. A long one
can come from a file: `run {"do":"send_to_tool.repeater","request":{"$file":"<path>"},"host":"<host>","port":443,"use_tls":true,"tab_name":"WF-01 checkout H1 variant"}`.

## 2. Organizer for the pairs
Store each request with the response it got:
`run {"do":"organizer.send","request":"<raw>","response":"<raw>","host":"<host>","port":443,"use_tls":true}`.

- `organizer.send` returns no item id. Never guess one for `organizer.annotate`.
- After the three sends, have the user check them:
  `run {"do":"ask_user","message":"Organizer now holds the WF-01 checkout H1 baseline, control and variant pairs. Confirm they are there."}`.

## 3. Annotate the original in Proxy history
Mark the browser's own request the hypothesis started from:
`run {"do":"proxy_annotate","id":1234,"comment":"WF-01 checkout H1 confirmed","highlight":"YELLOW"}`.

- `id` is the item's `id` from `proxy_history` (Burp's message id), not its `index` in the result list.
- The comment carries journey, hypothesis and outcome; `confirmed`, `refuted` and `inconclusive` all get one.

## 4. Findings: `confirmed` only
`run {"do":"findings.add","type":"<type>","url":"<url>","severity":"high","evidence":"<what you saw>"}`

- `evidence` says what the variant did that baseline and control did not, on which authorized object.
- Pick the severity from the impact you saw, not the class name.
- `refuted` and `inconclusive` stay in the annotation and the chat summary; they are never findings.

## 5. When something is missing

| Situation | Do |
|---|---|
| The hypothesis has no Proxy row (the request never went through the browser) | Report `no proxy row`; skip step 3 |
| `organizer.send` fails twice | Report `organizer unavailable` and put the raw request/response pairs in chat |
| A request or response was not kept | Say so. Never rebuild it from memory or resend it to fill the gap |
| A Repeater tab failed to open | Report it with the raw request in chat; do not retry with other names |

## 6. Chat summary
One block per hypothesis, so the conversation carries the state between turns:

```text
WF-01 checkout H1 (object-boundary): order id swap returns the other test account's order
prediction: test account B's session gets order 1001 of test account A
baseline 200 own order | control 200 own order | variant 200 order 1001 of A
outcome: confirmed  proxy id 1234  repeater: WF-01 checkout H1 *  finding: added
next: H2 (await user pick)
```

## 7. Clean up
When the journey is done, stop the profiles you started: `browser {"do":"stop_profile","id":"<id>"}`.
Listener and Autorize cleanup for several identities is in `identities.md`.
