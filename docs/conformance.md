# The conformance suite

`conformance/` is a language-neutral, HTTP-level test of the functions fngogen generates (#33). One probe matrix, written as data, runs against a generated function **server** over HTTP and asserts its authorization decisions. Every language backend must pass the same cases; a behaviour difference fails CI.

## Running it

```sh
make conformance          # the suite alone
make test                 # every package, the suite included
go test ./conformance/ -run 'TestConformance/go/optional-auth' -v   # one fixture
```

It needs what `make test` needs: Go and the module cache (generation runs `go get` and `go mod tidy` in each generated module). Each fixture is generated and built once, then every case for it runs against one server process per environment, so the whole suite takes about 20 seconds.

## What a run does

For each backend (a `Driver`) and each `conformance/cases/*.json`:

1. The driver generates the function from the file's `fixture` spec, with a stub implementation of every operation, and builds it.
2. For each distinct `server` environment among the cases, the suite starts a JWKS host of its own and the function server, with the runtime's environment contract: `PORT`, `AUDIENCE`, `ISSUER`, `JWKS_URL`, `FUNCTION_BASEPATH` (`/v1/probe`), plus the case's `server.env` (`CLOCK_SKEW_SECONDS`, `DEBUG`, `ANONYMOUS_ENTITLEMENTS`, ...).
3. Each case mints its token, sends its request and checks the answer. A case with `steps` gets a server of its own, because its steps change the host's state (a JWKS that comes up, a key rotation).
4. When the server stops, its whole stdout and stderr are checked: no claim value carrying PII (every minted `sub`, `email` and `name` carries the marker `pii-`) and no presented token, whole or its claims segment, may appear.

Every answer is also held to the contract of its status, from [function-authors.md](function-authors.md#status-codes-21-23-28):

- 401 and 403 carry exactly `{"error_message":"unauthorized"}` and `{"error_message":"forbidden"}`;
- 503 carries `Retry-After` of 1 to 30 seconds;
- a 2xx comes from the stub (`X-Conformance-Handler: ran`), not from anything else that answers.

## A case

```json
{
  "id": "grant-optional-alternative-without-grant-403",
  "pins": "{}: a verified token with entitlements but not the grant is 403, even though {} admits anonymous callers, as at the gate (#34).",
  "server": {"jwks": "primary", "env": {"CLOCK_SKEW_SECONDS": "5"}},
  "token": {"claims": {"entitlements": ["a"]}},
  "request": {"method": "PUT", "path": "/v1/users/u1", "headers": {"X-Store-Id": "vs1"}},
  "expect": {"status": 403, "identity": {"entitled": false, "verified": true}, "bodyExcludes": ["expired"]}
}
```

- `id` is unique across the suite; `pins` says what behaviour the case fixes, and the issue that set it.
- `server.jwks` is the document the host serves at startup: `primary` (the default), `rotated`, `overlap`, `hardening`, `empty`, `no-keys`, `oct-only`, `oversized`, or `down` (503).
- `token` is a recipe; leave it out to send no `Authorization` header. The zero recipe `{}` is a valid FAT with no `entitlements` claim. `key` is `primary`, `other` (never served), `rotated`, `hmac` (HS256), `none` (alg none) or `fresh` (a new key and kid per token); `kid` overrides the key's kid; `claims` go over the defaults (`null` sets null; `"-20s"`/`"+1h"` on `exp`, `nbf`, `iat` are offsets from now; `"$grant"` is the function grant, `$basePath` inside a string is `FUNCTION_BASEPATH`); `omit` drops default claims; `raw` sends a credential verbatim.
- `expect.identity` is what the stub was told about the caller: `entitled` when a non-empty alternative admitted the call, `verified` when the presented token verified (and then its `sub`).
- `steps` replaces `token`/`request`/`expect` with a list of them. A step may also switch the JWKS (`"jwks": "rotated"`), retry until it passes (`"within": "15s"`), send `repeat` concurrent requests, and bound the JWKS fetches it causes (`jwksFetchesAtMost`).
- `languages` limits a case to some backends, only for behaviour that is genuinely language-specific, and `why` must say why. `xfail` marks a known failure with its issue: the failure is logged, and a pass is an error, so the mark is removed with the fix.

A new fixture for the suite alone goes in `conformance/fixtures/`, so the golden manifest (`cmd/testdata/golden.sha256`), which covers `test-fixtures/`, is not touched.

## Adding a backend

A backend joins with a `Driver` (`conformance/driver_test.go`), listed in `drivers()`:

- `Generate(t, specPath) dir`: generate the function from the spec the way the backend's codegen Job does, replace the author's handler with a stub, and build it, once per fixture.
- `Start(t, dir, env) *Server`: run the built server with exactly `env` plus `PORT`. `startProcess` does that for any single-process server, and captures its output.

The stub must, for every operation:

- answer the operation's first declared 2xx response, with an empty or zero body;
- set `X-Conformance-Handler: ran`;
- on a secured function, report `X-Conformance-Entitled`, `X-Conformance-Verified` (`true`/`false`) and `X-Conformance-Sub`, from what the runtime hands a handler: the Go runtime's `UserContextKey` and `VerifiedTokenContextKey`.

The Go driver (`golang_driver_test.go`) builds `fngogen` and the pinned ogen from the checkout, runs `--prepare`, ogen and `fngogen` as `entry-point.sh` does, and writes the stub into `custom.go`, `custom_server.go` (which wraps the handler to write the report headers) and `conformance_stub.go`. No case changes when a backend is added.
