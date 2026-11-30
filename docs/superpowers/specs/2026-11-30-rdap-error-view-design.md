# RDAP negative answers

## Intent

A registry 404 used to print `rdap: HTTP 404` and then the whole error object,
including multi-kilobyte terms-of-service notices. The useful sentence was the
first field of a JSON blob. Make the negative answer read like the rest of the
curated output, and stop disagreeing with the WHOIS half about what "not
found" means.

## Decision

`emit_error()` in `src/whois/rdap.rs` renders the response as

```
% RDAP source: <url>
% HTTP <status> <title>
% <description line>
```

using the registry's `title` and `description`, one `%` line per description
line, with control characters neutralised by the existing `comment()` helper.
Notices are dropped: on an error they only bury the message.

A 404 exits 0. The C client exits 0 for `No match for domain "…"`, so a
registry saying "no such object" is a successful query in both modes. Every
other non-2xx exits 1 and still shows the registry's wording.

`--json` writes the raw body to stdout and keeps the same exit status. A body
that does not contain a usable description falls back to `% HTTP <status>` plus
a pointer to `--json`.

## Alternatives

- Exit 1 for every non-2xx: scripts could tell "not found" from "broken" by the
  status, but the two modes would disagree for the same query.
- Keep the view on stderr: stdout stays empty, and scripts have to parse text.

## Non-goals

No retries, no WHOIS fallback, no change to successful responses.

## Tests

`tests/rdap.rs` covers the 404 view and exit status, other statuses, `--json`
on an error, a non-JSON body, and line/escape injection through the error
fields.
