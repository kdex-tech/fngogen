# Notes for function authors

What a function author needs to know about the code fngogen generates. The design behind the security model is in `docs/superpowers/specs/2026-11-01-fat-only-function-security-design.md`.

## Files

- `main.go` and `default.go` are regenerated on every run. Don't edit them.
- `custom.go`, `custom_server.go` and `custom_raw.go` are yours. fngogen writes them once and never overwrites them.

## 0.8.0: security behaviour changes

These apply to every function whose spec declares security, at its next regeneration.

### Only the Function Access Token is accepted (#18)

- Whatever schemes the spec declares (bearer, oauth2, openIdConnect, apiKey), the function accepts one credential: the host-minted Function Access Token (FAT) in `Authorization: Bearer`.
- Its only authority is the `entitlements` claim, checked against each security alternative of the operation. `scope`, `scopes` and `scp` grant nothing. API keys in headers, cookies or the query are not read.
- An operation that also declares an empty alternative (`{}`) admits a caller with no token, or with a valid token that satisfies no other alternative. That call runs without claims.

### Status codes (#21, #23, #28)

| Request | Answer |
|---|---|
| No token, or an invalid or expired one | 401 `{"error_message":"unauthorized"}` |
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

### Claims and logs (#26, #30)

- Read the verified token's claims with `ctx.Value(UserContextKey).(jwt.MapClaims)`, and the raw token, to exchange it, with `RequestTokenFromContext(ctx)`.
- The generated stubs no longer print the caller's claims. With `DEBUG=true`, the generated security logs claim names and binding keys, never their values. Don't log claim values in your handlers either: they carry PII.

### Codegen (#16, #20, #24)

- Functions are generated with fngogen's pinned ogen, offline, unless the module already requires another ogen version. The function's ogen runtime is the generator's version.
- A generation that fails `go vet` or doesn't build fails the codegen Job.
- `.env` is sourced with `. ./.env`. It can no longer lower the entitlements version floor.

## Known limits

- **A revoked key stays trusted while the host is unreachable.** Once the JWKS has loaded, the function keeps the last keys when a refresh fails. A key the host revoked is trusted until a refresh succeeds.
- **A rotated key can wait up to a minute.** An unknown `kid` triggers at most one JWKS fetch a minute. A token signed with a just-rotated key can get 401 until that window passes; a retry then succeeds.
- **fnnodejsgen** has none of the 0.8.0 changes above yet (#33).
