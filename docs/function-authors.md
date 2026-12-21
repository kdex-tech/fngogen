# Notes for function authors

What a function author needs to know about the code fngogen generates. The design behind the security model is in `docs/superpowers/specs/2026-11-01-fat-only-function-security-design.md`.

## Files

- `main.go` and `default.go` are regenerated on every run. Don't edit them.
- `custom.go`, `custom_server.go` and `custom_raw.go` are yours. fngogen writes them once and never overwrites them.

## Breaking changes in 0.8.0

Each change, and what to do about it. The sections below give the details.

| Change | Migration |
|---|---|
| An operation whose every alternative holds an apiKey scheme fails generation and admission. | Add a `{bearer: [...]}` alternative with the entitlements the operation needs, beside the apiKey ones. |
| An alternative that mixes an apiKey scheme with `bearer` or `oauth2` is refused. | Split it into separate alternatives: `[{bearer: [x]}, {apiKeyHeader: [x]}]`. |
| `oidc` and `openIdConnect` are refused. | Use `bearer` or `oauth2`. |
| Any other unknown scheme name (`Bearer`, `basic`, `jwt`, a typo) is refused. | Use one of the five allowed names: `bearer`, `oauth2`, `apiKeyCookie`, `apiKeyHeader`, `apiKeyQuery`. |
| A valid token that satisfies none of the operation's alternatives gets 403, not 401. | In clients and handlers that matched 401 for "signed in but not allowed", match 403 too, and don't re-authenticate on it. |
| `{bearer: []}` needs a token holding at least one entitlement; a token holding none gets 403, and `ANONYMOUS_ENTITLEMENTS` is no longer read. | Give the caller an entitlement, or declare `{}` beside it if the operation is meant to be anonymous. |
| A hand-written `api.WithErrorHandler` fails generation of a secured function. | Remove it, and set `NonSecurityErrorHandler` instead (see "Your own error handler"). |
| `CLOCK_SKEW_SECONDS` and `SHUTDOWN_GRACE_SECONDS` are capped at 300; a larger value is logged and the default used. | Set each to 300 or less. |
| The fngogen image runs as `65532:65532`, and its binaries are no longer world-writable. | The codegen Job already runs as 65532. Run the image elsewhere with a `WORKDIR` that UID can write. |

## After 0.8.0: the function grant (#34)

- A secured operation now also requires the FAT's `entitlements` to hold the function grant, `functions:<basePath>:read`, besides one of its alternatives. It is the grant host-manager's gate requires on every request to the function, whatever the HTTP method.
- `<basePath>` is the KDexFunction's `spec.api.basePath`, which host-manager passes to the function as `FUNCTION_BASEPATH`. A secured function refuses to start without it, as it does without `AUDIENCE`, or with a value the entitlements library can't name the grant by (one containing `:`).
- The function reads `FUNCTION_BASEPATH` at startup, so a change to `spec.api.basePath` takes effect in the function at its next redeploy; until then the gate, which reads the live value, and the function may disagree on the grant.
- The grant is matched as the gate matches it, so `functions:read`, `functions:*:read` and `functions:<basePath>:all` hold it too. `functions:<basePath>:write` does not.
- It is checked once per request, before the alternatives, on every operation that verifies a token. A valid token holding entitlements but not the grant gets 403 on each of them, including one whose alternatives put `{}` beside a non-empty one (`[{}, {bearer: [a]}]`), as at the gate.
- A token holding no entitlement (the claim absent, `null` or `[]`) is the gate's anonymous caller: the gate let it through on the host's anonymous entitlements, which the function doesn't have. It still satisfies only `{}`, as before, so it is admitted as anonymous there and refused (403) elsewhere.
- A blank string claim (`"  "`) is one empty entitlement, as the gate reads it: not anonymous, and not the grant, so it gets 403 on every operation that verifies a token, including `[{}, {bearer: []}]`. Host-minted FATs carry an array, so only a hand-made token has this shape.
- An operation whose only alternative is `{}` (`security: [{}]`), like one with `security: []`, verifies no token: any token presented there, bad, blank or without the grant, is ignored, and the call is served as anonymous.
- A call with no token is never checked for it: `{}` and `security: []` stay anonymous. The proxy sends anonymous callers no FAT.
- **Not a breaking change** for any FAT host-manager v0.40.4 or later mints:
  - Proxied calls: the gate refuses a caller who holds any entitlement but not the grant, so every FAT that carries entitlements holds it. A FAT for a caller holding no entitlement carries none, and satisfies only `{}`, as before.
  - Token exchange and `client_credentials` with `resource`: since v0.40.4 these mints check the same grant, so they issue no FAT the gate would refuse.
  - Behind an older host-manager, a `client_credentials` or exchanged FAT whose client lacks the grant is now refused (403). Grant the client `functions:<basePath>:read`, or upgrade host-manager.

## 0.8.0: security behaviour changes

These apply to every function whose spec declares security, at its next regeneration.

### Only the Function Access Token is accepted (#18)

- Whatever schemes the spec declares, the function accepts one credential: the host-minted Function Access Token (FAT) in `Authorization: Bearer`.
- Its only authority is the `entitlements` claim, checked against each security alternative of the operation. `scope`, `scopes` and `scp` grant nothing. API keys in headers, cookies or the query are not read.
- An operation that also declares an empty alternative (`{}`) admits a caller with no token, or with a valid token that satisfies no other alternative. That call runs without claims under `UserContextKey` (see "Claims and logs").

### What each security scheme means (#25)

A function's spec also tells the proxy which credentials to admit. Each scheme name in a security requirement means:

| Scheme | Proxy (host-manager gate) | Function (generated code) |
|---|---|---|
| `bearer` | checks the strings against the caller's entitlements | checks the strings against the FAT's `entitlements` |
| `oauth2` | checks the strings against entitlements, satisfiable only by API-key (PAT-bridge) callers; also publishes RFC 9728 metadata | checks the strings against the FAT's `entitlements`, exactly like `bearer` |
| `apiKeyCookie` / `apiKeyHeader` / `apiKeyQuery` | a marker, "this function accepts API keys", which turns on the PASETO bridge. An alternative holding one can never be satisfied at the gate. | ignored: an alternative holding one is dropped |
| `oidc` (`openIdConnect`) | nothing | refused, at admission and at generation |

- Declare API keys as their own alternatives beside a `bearer` or `oauth2` one, for example `[{bearer: [x]}, {apiKeyHeader: [x]}, {apiKeyQuery: [x]}]`. The function checks `{bearer: [x]}` only.
- `{bearer: []}` asks for a valid token holding at least one entitlement, as at the gate, which files a caller's entitlements under `bearer` only when there is one: no token gets 401, a valid token holding none gets 403 (on `[{}, {bearer: []}]` it is admitted through `{}`, signed in but not entitled). `{}` (or `security: []` on the operation) is anonymous: no token needed.
- The function applies no anonymous entitlement set: `ANONYMOUS_ENTITLEMENTS` is not read.
- Admission (nexus-manager) and generation both refuse, naming the operation and the alternative:
  - any `oidc` or `openIdConnect` scheme, anywhere;
  - any other scheme name outside `bearer`, `oauth2`, `apiKeyCookie`, `apiKeyHeader` and `apiKeyQuery`, such as `Bearer`, `basic` or the typo `apikeyHeader`: the gate fills no slot for it, so nothing could satisfy it there;
  - an operation whose every alternative holds an apiKey scheme (and no `{}`): nothing can satisfy it;
  - an alternative that mixes an apiKey scheme with `bearer` or `oauth2`, such as `{apiKeyHeader: [], bearer: [x]}`: nothing can satisfy it at the gate. Use separate alternatives.
- **Breaking:** before #25 an apiKey alternative was rewritten to `bearer`, so a scopeless one (`{apiKeyHeader: []}`) admitted any valid FAT at the function, and `--prepare` warned about it. Such an alternative is now dropped; alone, it fails generation.

### Status codes (#21, #23, #28)

| Request | Answer |
|---|---|
| No token, or an invalid or expired one | 401 `{"error_message":"unauthorized"}` |
| A valid token holding entitlements but not the function grant (#34), whatever the operation's alternatives | 403 `{"error_message":"forbidden"}` |
| A valid token that satisfies none of the operation's alternatives (no `{}`) | 403 `{"error_message":"forbidden"}` |
| A token, while the host's JWKS has not loaded | 503 with `Retry-After` |

- The 401 body no longer says why the token was refused. The reason is in the function's log, quoted and capped in length.
- Clients answer a 401 by re-authenticating. A 403 means re-authenticating won't help.

### The function starts without the host's JWKS (#28)

- The function no longer exits when the host's JWKS is unreachable at startup. It retries in the background, with backoff from 1 s to 30 s, and answers 503 to calls presenting a token meanwhile.
- A JWKS with no usable public signing key, or larger than 1 MiB, counts as not loaded. Once keys have loaded, such a refresh leaves them in place.

### Tokens are checked more strictly (#13, #23, #29, #32)

- `exp` is required. `alg` must be a public-key signature (RS, PS, ES, EdDSA) that the key in the host's JWKS allows. `none` and HMAC are refused.
- `sub` must be a non-blank string.
- `exp`, `nbf` and `iat` allow a clock skew of `CLOCK_SKEW_SECONDS`, default 30, at most 300. `iat` may not be in the future beyond it.

### Environment variables

| Variable | Default | Range | Out of range |
|---|---|---|---|
| `CLOCK_SKEW_SECONDS` | 30 | 0 to 300 | logged, default used |
| `SHUTDOWN_GRACE_SECONDS` | 20 | 0 to 300 | logged, default used |
| `FUNCTION_BASEPATH` (#34, set by host-manager) | none: required by a secured function | the function's `spec.api.basePath` | empty, or containing `:`: the function exits at startup |

### Your own error handler (#21)

- **Breaking:** fngogen now refuses to generate a secured function whose hand-written files call `api.WithErrorHandler`. The generated `SecurityErrorHandler` is applied after `ServerOptions()`, so your handler would never be called.
- Remove the option, and set `NonSecurityErrorHandler` instead. It receives every error that is not a security error, such as a request body that fails to decode or an error your operation returns:

  ```go
  func init() {
  	NonSecurityErrorHandler = func(ctx context.Context, w http.ResponseWriter, r *http.Request, err error) {
  		ogenerrors.DefaultErrorHandler(ctx, w, r, err)
  	}
  }
  ```

- Security errors always get the generated answers above.
- That includes a function whose operations all share a `default` response. ogen then generates `NewError` in your handler and passes security errors to it, not to the error handler. `main.go` wraps your handler so that security errors get the same 401, 403 or 503 (with `Retry-After`) and the same generic body, and never reach your `NewError`. Every other error, such as a body that fails to decode or an error your operation returns, still goes to your `NewError` unchanged. It must set a status code: ogen answers 0 as 200.

### Raw handlers: flush and hijack through `http.NewResponseController`

- ogen wraps the `http.ResponseWriter` it hands every raw handler (`custom_raw.go`) in a status recorder that has only `WriteHeader` and `Unwrap`. So `w.(http.Flusher)` and `w.(http.Hijacker)` fail in every function, whatever its spec.
- Flush with `http.NewResponseController(w).Flush()`, and take over the connection with `http.NewResponseController(w).Hijack()`. Both reach the server's writer through `Unwrap`, including through the extra wrapper `main.go` adds when the operations share a `default` response.
- A library that type-asserts `http.Hijacker` on the writer it is given can't upgrade the connection in a raw handler.

### Claims and logs (#25, #26, #30)

- Read the verified token's claims with `ctx.Value(UserContextKey).(jwt.MapClaims)`. They are set only when a non-empty alternative admitted the call: the caller is entitled.
- `ctx.Value(VerifiedTokenContextKey).(jwt.MapClaims)` holds the claims of any token that verified, whether or not it satisfied an alternative: the caller is signed in. On `[{}, {bearer: [a]}]`, a valid token lacking `a` is admitted through `{}` with `VerifiedTokenContextKey` set and `UserContextKey` unset. With no token, or on an operation that verifies none (`{}` only, `security: []`), it is unset. Never authorize on it. It is a separate map from `UserContextKey`'s, so changing one does not change the other; the values inside are shared, so treat both as read-only.
- Read the raw token, to exchange it, with `RequestTokenFromContext(ctx)`.
- The generated stubs no longer print the caller's claims. With `DEBUG=true`, the generated security logs claim names and binding keys, never their values. Don't log claim values in your handlers either: they carry PII.

### Codegen (#16, #20, #24)

- Functions are generated with fngogen's pinned ogen, offline, unless the module already requires another ogen version. The function's ogen runtime is the generator's version.
- A generation that fails `go vet` or doesn't build fails the codegen Job.
- `.env` is sourced with `. ./.env`. It can no longer lower the entitlements version floor.

## Conformance suite

The security behaviour above is pinned over HTTP by the conformance suite in `conformance/`, which `make test` runs (`make conformance` runs it alone). Every language backend must pass the same cases. [conformance.md](conformance.md) says how to run it, how a case is written, and how a backend adds its driver.

## Known limits

- **A revoked key stays trusted while the host is unreachable.** Once the JWKS has loaded, the function keeps the last keys when a refresh fails. A key the host revoked is trusted until a refresh succeeds.
- **A rotated key can wait up to a minute.** An unknown `kid` triggers at most one JWKS fetch a minute. A token signed with a just-rotated key can get 401 until that window passes; a retry then succeeds.
- **fnnodejsgen** has none of the 0.8.0 changes above yet, nor the function grant (#33).
