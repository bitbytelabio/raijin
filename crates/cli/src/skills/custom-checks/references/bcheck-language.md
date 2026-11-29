# The BCheck language

A BCheck is one file: a metadata block, optional variables, then exactly one `given` block.
`run {"do":"bcheck_validate","script":"<bcheck>"}` checks everything on this page offline.

```
metadata:
    language: v2-beta              # or v1-beta
    name: "What it finds"
    description: "One sentence"    # optional, warned when missing
    author: "You"                  # optional, warned when missing
    tags: "active", "injection"    # optional

define:                            # optional: values worked out once per run
    marker = `{random_str(8)}`

run for each:                      # optional: the whole check runs once per value
    suffix = ".bak", ".old"

given request then
    ...statements...
```

## What a check runs on

| `given` | Runs once per |
|---|---|
| `response` | response Burp sees (passive: nothing is sent) |
| `request` | request the audit visits |
| `host` | host |
| `path` | path (v2-beta) |
| `insertion point` | insertion point; narrow it with `any`, `query`, `header`, `body`, `cookie` joined by `or`: `given query or body insertion point` |

## Statements
- `if <condition> then ... end if`, with any number of `else if <condition> then` and one `else then`.
- Conditions: `<a> matches "<java regex>"`, `<a> differs from <b>`, `<a> in <b>` (substring),
  `<a> is <b>` (equal), `any interactions` / `dns interactions` / `http interactions` /
  `smtp interactions`, joined by `and`, `or` and `not(...)`. `and` binds tighter than `or`; brackets
  group.
- `send request [called <name>]:` followed by a raw request in a backtick string, or by changes to the
  current request:

| Change | Targets |
|---|---|
| `appending` / `replacing` (the default) | `headers:` (`"Name": value`, comma-separated), `queries:`, `query_string:` (v2-beta), `path:`, `method:`, `body:` |
| `removing` | `headers:` / `queries:` with a list of names, or `query_string`, `path`, `method`, `body` |

- `send payload [called <name>]:` then `appending: <value>` or `replacing: <value>`: only in
  `given ... insertion point`.
- `report issue:` stops the check; `report issue and continue:` (v2-beta) keeps going. Fields in this
  order: `name:` (v2-beta, optional), `severity:` (`info`, `low`, `medium`, `high`), `confidence:`
  (`certain`, `firm`, `tentative`), then `detail:` and `remediation:` in either order, each at most once.

## Values

| Name | Holds |
|---|---|
| `base` | the request and response the check started from |
| `latest` | the last request sent and its response |
| `<called name>` | the request sent with `called <name>` and its response |
| `user_agent` | Burp's User-Agent |
| `insertion_point_base_value` | the insertion point's original value (insertion point checks only) |

A request value has `.request` and `.response`. `.request` has `method`, `url`, `http_version`,
`headers`, `body`; `.response` has `status_code`, `headers`, `body`, `http_version`, `url`; a `url` has
`protocol`, `host`, `port`, `path`, `file`, `query`: `{base.request.url.path}`,
`{probe.response.status_code}`. `{probe}` alone compares the whole exchange.

Keep `define:` variables out of `run for each:` values: Burp loads such a script, but the checker warns,
since a scan may not resolve them there.

## Functions

| Function | Arguments |
|---|---|
| `generate_collaborator_address()` | none (brackets optional) |
| `random_str(n)` | a length, 0 to 9999999 |
| `to_lower(x)`, `to_upper(x)` | one value |
| `base64_encode(x)`, `base64_decode(x)` | one value |
| `md5(x)`, `sha1(x)`, `sha256(x)` | one value |
| `regex_replace(x, "<regex>", "<replacement>")` | three values |

Function names and `base`, `latest`, `user_agent`, `insertion_point_base_value` cannot name a variable or
request.

## Strings
- `"..."` is literal text: `{x}` stays as written; `\"` is a quote.
- `#` starts a comment to the end of the line.
- Backtick strings interpolate `{variable}` and `{function(...)}`; `\{` is a literal brace, and `\n`,
  `\r`, `\t`, `\s`, `\b`, `\f` are escapes there only.
- A backtick string over several lines (a raw request) becomes CRLF lines with leading spaces trimmed;
  end it with an empty line for a request without a body.

## v1-beta or v2-beta
Write `v2-beta`. `v1-beta` lacks `given path`, `report issue and continue`, `name:` in `report issue` and
`query_string`; old library checks use it and still load.

## A complete check
```
metadata:
    language: v2-beta
    name: "Expression evaluated"
    description: "Sends an arithmetic expression to each query or body insertion point and looks for its result"
    author: "Raijin"
    tags: "active", "injection"

define:
    expression = "{{7331*7}}"
    product = "51317"

given query or body insertion point then
    if not({product} in {base.response.body}) then
        send payload called probe:
            appending: {expression}

        if {product} in {probe.response.body} then
            report issue and continue:
                name: "Template expression evaluated"
                severity: high
                confidence: tentative
                detail: `The value {insertion_point_base_value} followed by {expression} came back as {product}.`
                remediation: "Do not evaluate user input as a template."
        end if
    end if
```
