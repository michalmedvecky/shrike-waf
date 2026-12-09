# Admin API contract suite

Checks a server against the admin API contract (C3,
`dev-docs/contracts/admin-api/openapi.yaml`): the daemon now, the control
plane gateway from M5. Work package X8, owner team 3.

## Against a server

```sh
SHRIKE_API_TOKEN="$(sudo cat /var/lib/shrike/api-token)" scripts/check contract http://127.0.0.1:7480
```

The token comes from `SHRIKE_API_TOKEN`, or from the file
`SHRIKE_API_TOKEN_FILE` names when you can read it yourself. The daemon's
`api.token_file` is readable by root and the daemon only, hence `sudo cat`
above: it keeps `go test` from running as root. Leave both unset for a
daemon with `api.auth: none`. The run starts with one `GET /v1/status`: a
missing or rejected token stops it there with one error.

Arguments after the URL go to `go test`. To run one step:

```sh
scripts/check contract http://127.0.0.1:7480 -run 'TestLive/apply'
```

A step that works on the run's resources creates them first. A filtered run
does not check that every operation was exercised.

| Variable | Effect |
| --- | --- |
| `SHRIKE_CONTRACT_SPEC` | Another copy of the contract. |
| `SHRIKE_CONTRACT_REQUIRE_EVENTS=1` | Fail when the server has no events, instead of checking `getEvent` and `labelEvent` for errors only. For runs after traffic was sent (the W6/W7 end-to-end tests), so that the event schemas are checked on real events. |

Every response is checked against the contract: the status is documented
for the operation (405 is allowed anywhere), the media type is documented
for that status, the body validates against the schema (JSON Schema
2020-12, formats and base64 content asserted), required headers are present
and valid, and a problem's `status`, `type` and `title` match each other
and the table of `Problem`. On top, the steps check behaviour the schemas
cannot express: authentication on every operation that requires a token
(no token, wrong token, `WWW-Authenticate`; operations whose `security`
list holds the empty requirement `{}`, such as `/healthz` and `/metrics`,
are optionally public and are checked for 200 instead), the failed-authentication rate limit and `Retry-After`,
the `Origin` and `Host` checks, pagination and `limit` bounds, create-only
`PUT` with `If-None-Match: *`, `If-Match` and `412`, `ETag` stability across
no-op writes, dry runs, unknown keys (`422` naming the key), malformed
JSON, wrong media types, oversized bodies, malformed path parameters,
deleting resources in use (`409` naming the referrer), apply, revisions,
artifacts and events.

What it changes on the server: it creates resources named `ct-<random>-*`
(an EngineConfig copied from an existing one, a Policy, a Site and an
Exception) and deletes them again, also when a step fails; it uploads and
deletes one small artifact. Rollback, reload and labelling run with
`dry_run=true`. It needs one existing EngineConfig to copy (a fresh install
has `ml-default`). Each full run creates about ten revisions (four creates,
a PATCH, an apply, four deletes); the daemon keeps the last 50, so repeated
runs push older revisions out of the history. The rate limit step sends a
burst of failed authentications, so do not run it against a daemon others
are using.

If creating the run's resources fails, the steps that need them are skipped
with one message instead of reporting 404s and 409s about resources that do
not exist, and the coverage check lists what was left out without failing
each operation.

With no events on the server, `getEvent` and `labelEvent` are checked for
errors only and the run says so (unless `SHRIKE_CONTRACT_REQUIRE_EVENTS=1`);
every other operation must return a 2xx at least once or the run fails.

## Self-tests (no server)

```sh
scripts/check go
```

runs `go test ./...` in `controlplane/`, which includes the self-tests: every
schema compiles, every response example in the contract passes the
response checker with its documented headers, every schema and request
example validates, the bodies the suite sends validate (and the ones it
sends as invalid do not), the checker rejects a set of broken responses, its
problem table equals the one in the `Problem` schema, path parameters are
percent-encoded once, and the live steps together exercise every operation
of the contract. A new
operation fails the coverage self-test until a step exercises it: add it to
a step in `live_test.go` and to that step's `ops`.
