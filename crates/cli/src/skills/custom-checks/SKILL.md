---
name: custom-checks
description: Use when Burp Scanner should look for something it does not: pick a BCheck, script scan check or Bambda check, validate it offline, dry-run, import, scan narrowly, confirm, remove.
---
# Custom scan checks

Teach Burp Scanner one new check and run it where an audit runs. A one-off test of one endpoint is
`http-testing` or a probe (`recon-probes`), not a check.

## Pick the kind

| You need | Kind | Start from |
|---|---|---|
| A pattern in responses or requests | passive BCheck | `run {"do":"custom_check.bcheck_create","name":"<name>","description":"<what it finds>","type":"passive_response","match_pattern":"<regex>","severity":"low","confidence":"firm"}` |
| A payload per insertion point and a marker in the answer | BCheck `given ... insertion point` | `type` `insertion_point`, or a written BCheck |
| One request per host or path | BCheck `given host` / `given path` | `host_level` / `path_level` |
| A blind effect | BCheck with `generate_collaborator_address()` and `dns interactions` | `collaborator` |
| AND/OR condition lists or chained payload steps | script scan check | `scan-checks.md` |
| Logic a BCheck cannot express | Bambda scan check (`SCAN_CHECK_*`) | `run {"do":"bambda.templates"}` |

Prefer a BCheck: it is a plain file, the library has 260+ of them, and `bcheck_validate` checks it
without Burp.

## Workflow
1. Search the library first: `run {"do":"data_search","source":"bchecks","query":"<technology or class>"}`,
   then `run {"do":"data_get","id":"<id>"}`. A fit is imported as is with
   `run {"do":"data_import","id":"<id>"}`.
2. Write or adapt. A structured definition goes through `custom_check.bcheck_create` (its text is written
   as strings, never as BCheck code). A hand-written check starts from
   `run {"do":"custom_check.bcheck_templates"}` and `guide {"topic":"custom-checks/references/bcheck-language.md"}`.
3. Validate offline: `run {"do":"bcheck_validate","script":"<bcheck>"}`. Fix every error and read the
   warnings. A file can be passed as `{"$file":"<path>.bcheck"}` in place of the script text.
4. Dry-run a structured definition against recorded history, which sends nothing:
   `run {"do":"custom_check.bcheck_dry_run","type":"passive_response","match_pattern":"<regex>"}`. Many
   matches before any payload means the pattern is too broad.
5. Import with `run {"do":"custom_check.bcheck_import","script":"<bcheck>"}`. Raijin runs the same check
   first and imports nothing on errors. `"validate":false` hands the script to Burp as is; use it only when
   Burp's language is newer than the checker.
6. Scan narrowly: `run {"do":"scanner.start_audit","urls":["<url>"]}`, then
   `run {"do":"scanner_task.status","task_id":"<id>"}` until `state` is `ended`, then
   `run {"do":"scanner_task.issues","task_id":"<id>"}`. With MCP Tasks the audit is a task that ends the
   same way.
7. Confirm each issue with your own `http_send_request`, then
   `run {"do":"findings.add","type":"<type>","url":"<url>"}`.
8. Remove it with `run {"do":"custom_check.bcheck_remove","id":"<id>"}`: it is deleted from Burp and its
   `.bcheck` file (`removed_from_burp: true`). Keep what worked with
   `run {"do":"data_add","kind":"bcheck","name":"<name>","category":"<category>","script":"<bcheck>"}`.

## What bcheck_validate catches
- Syntax: blocks, `end if`, quotes, severities and confidences, report fields, one `given`.
- Structure: `metadata:` with `language:` and `name:`, each field once; `detail:`/`remediation:` once per
  `report issue`.
- Where actions run: no `send request` in `given response`; `send payload` and
  `insertion_point_base_value` only in `given ... insertion point`.
- Names and properties: undeclared variables, reserved names (`base`, `latest`, function names),
  properties that requests and responses do not have, function argument counts, `random_str` lengths.
- `v1-beta` limits: `given path`, `report issue and continue`, `name:` in an issue and `query_string` need
  `v2-beta`.
- Warnings: no `description:`/`author:`, a `passive` tag on a check that sends requests, Collaborator
  interactions without `generate_collaborator_address()`, `define:` values inside `run for each:`.

It does not check Java regexes or what a check finds: the dry run and a narrow audit do.

## Pitfalls
- `"..."` is literal; only backtick strings interpolate `{...}`, and `\{` escapes a brace.
- `report issue` ends the check; `report issue and continue` keeps going.
- Use a control: `base`, or a harmless variant that must differ from the payload's answer.
- Issues merge per check and name: one finding per URL, not one per payload.
- BChecks need Burp Professional. `bcheck_list` lists every BCheck in Burp (`burp-<n>` ids last until
  Burp restarts). On a Burp build without a name map (`burp.internals`) `bcheck_remove` only stops
  tracking (`removed_from_burp: false`); delete the check in Burp then.
- A check runs only where an audit runs: it finds nothing on pages no audit reaches.

## Done when
The check finds the issue on a narrow audit, the issue is confirmed and recorded, and the check is removed
(or saved with `data_add`).

## References
- `guide {"topic":"custom-checks/references/bcheck-language.md"}`: the BCheck language, by example.
- `guide {"topic":"custom-checks/references/scan-checks.md"}`: script scan checks, dry runs, check
  registration, Bambda scan checks.
- `guide {"topic":"data-library"}`: PortSwigger's BChecks and your own saved checks.
