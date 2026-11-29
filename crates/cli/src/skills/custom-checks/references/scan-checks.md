# Script scan checks and Bambda scan checks

BChecks are in `SKILL.md` and `bcheck-language.md`; this page covers the other kinds.

## Script-mode scan checks
Read `run {"do":"custom_check.scancheck_templates"}` first.

- Passive, conditions joined by `match_mode` `all` or `any`:
  `run {"do":"custom_check.scancheck_create_passive","name":"<n>","description":"<d>","severity":"low","confidence":"firm","issue_detail":"<d>","conditions":["<...>"],"match_mode":"any"}`.
- Active, with payload steps:
  `run {"do":"custom_check.scancheck_create_active","name":"<n>","description":"<d>","severity":"high","confidence":"firm","issue_detail":"<d>","steps":["<...>"]}`.
  Payload steps each have their own `match_mode`; `stop_if_no_match` `false` makes a step optional; a step
  without response conditions only primes the target, so it counts once answered but is never evidence.
- An active check reports only when a step matches and the unmodified request would not have matched the
  same conditions. That unmodified request is sent before the first payload, so a payload the application
  stores cannot hide its own match.
- `run {"do":"custom_check.scancheck_list"}` and `run {"do":"custom_check.scancheck_remove","id":"<id or name>"}`
  manage them.

## Dry runs before deploying
`run {"do":"custom_check.bcheck_dry_run","type":"passive_response","match_pattern":"<regex>"}` and
`custom_check.scancheck_dry_run` take the same definition and evaluate it against the proxy history already
recorded (`url_pattern`, `in_scope_only`, `max_items`, `max_matches`).

- Nothing is imported or sent.
- A passive check lists what it would report; an active one shows how many recorded responses already satisfy
  its conditions without a payload (a high count means the conditions are too broad).

## Lower-level routes
`scanner.register_check`, `run {"do":"scanner.unregister_check","check_name":"<id or name>"}` and
`run {"do":"scanner.import_bcheck","script":"<bcheck>"}`. Creating a check under an existing name replaces it.
`scanner.import_bcheck` runs the same BCheck check as `custom_check.bcheck_import`.

## Bambdas
`run {"do":"bambda.templates"}` gives the envelope format, known functions and locations, and starting
templates. Then `run {"do":"bambda.import","script":"<bambda>"}` imports an envelope or a bare lambda body;
the result carries its `id`, and importing that id again replaces it. `run {"do":"bambda.list"}` lists
Burp's Bambda library and `run {"do":"bambda.remove","id":"<id>"}` deletes one.

## Bambda scan checks
A Bambda with a `SCAN_CHECK_*` function and location `SCANNER` runs as a scan check, in Java, with the
Montoya API:

| Function | Runs | Returns |
|---|---|---|
| `SCAN_CHECK_PASSIVE_PER_REQUEST` | per request and response | an `AuditResult` for `requestResponse`; sends nothing |
| `SCAN_CHECK_PASSIVE_PER_HOST` | once per host | the same |
| `SCAN_CHECK_ACTIVE_PER_REQUEST` | per request | an `AuditResult`; sends requests with `http.sendRequest(...)` |
| `SCAN_CHECK_ACTIVE_PER_HOST` | once per host | the same |
| `SCAN_CHECK_ACTIVE_PER_INSERTION_POINT` | per insertion point | an `AuditResult`; builds requests with `insertionPoint.buildHttpRequestWithPayload(...)` |

Import a bare body with its function and location:
`run {"do":"bambda.import","script":"<lambda body returning an AuditResult>","name":"<name>","function":"SCAN_CHECK_ACTIVE_PER_REQUEST","location":"SCANNER"}`.
Remove it with `run {"do":"bambda.remove","id":"<id>"}`.
