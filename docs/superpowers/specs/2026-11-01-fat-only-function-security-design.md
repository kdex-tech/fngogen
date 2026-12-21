# Generated functions accept only the Function Access Token

Date: 2026-11-01. Tracks kdex-tech/fngogen#18. Applies to fngogen and fnnodejsgen. The function contract (`FUNCTION_CONTRACT.md`, kdex-tech/kdex-crds#28) records the result.

## Intent

A KDexFunction's `spec.api` may declare several security schemes on an operation: `bearer`, `oauth2`, `apiKeyCookie`, `apiKeyHeader`, `apiKeyQuery` and `oidc` (type `openIdConnect`). **The host honors all of them.**
- The host gate authorizes the request.
- The proxy then forwards a Function Access Token (FAT) in `Authorization: Bearer`. The FAT is a host-signed JWT with `aud` = the function's address. Its `entitlements` claim holds the caller's role-resolved grants.

**The generated function does not mirror this.** It runs a separate handler per scheme, and two of them read the wrong claim:
- The `oauth2` and `openIdConnect` handlers read a `scopes` claim. No host-minted token carries one, so every oauth2-only or openIdConnect-only operation refuses every caller.
- The `apiKey*` handlers verify the raw PASETO API key, which the proxy also forwards, and authorize on its `scp` claim.
  - `scp` comes from the mint request's body. The mint handler never checks it against what the subject holds. host-manager treats it as revocation metadata.
  - So a caller who reaches the function directly can grant themselves any authority.
  - Through the proxy, a developer key minted for the host audience fails the function's own audience check.

**The fix:** a generated function accepts exactly one credential, the FAT, and authorizes on its `entitlements` claim against the operation's requirement strings, whatever scheme they were declared under.
- The host keeps every scheme.
- The published API description keeps every scheme.
- Only the function's own check narrows.

## Goals

- Every generated operation that declares security verifies the FAT from `Authorization: Bearer` and authorizes on `entitlements`. Nothing else is checked: no PASETO, no `scp`, no `scope`/`scopes`, no `X-API-TOKEN` cookie/header, no `api_token` query.
- The function's decision matches the gate's on every request that came through the proxy. An operation the gate admits, the function admits, and the reverse.
- OR-of-AND semantics are preserved exactly. An operation's `security` list is a list of alternatives, and each alternative is satisfied when the FAT's `entitlements` hold every requirement string in it, across all of its schemes.
- Optional authentication works. An empty alternative `{}` admits a caller with no token. A caller whose FAT lacks the permission falls through to `{}` instead of being refused.
- Requirement `{placeholder}` binding (fngogen#15, `x-entitlement-binding`) keeps working unchanged.
- fngogen and fnnodejsgen behave identically.

## Non-goals

- **No host-manager change.**
  - The proxy, the gate, `/-/apitokens/mint` and the token endpoint stay as they are.
  - In particular `/-/apitokens/mint` keeps accepting any `aud` and `scp`.
  - No new endpoint issues a FAT to a person.
- **Service-backed functions (`spec.backend`, e.g. knowdb) are out of scope.** They run their own auth. knowdb is separately dropping its `X-API-Key` path (mmstore #1017) and will accept only the host's bearer token.
- **Callback endpoints the host itself calls** (event hooks, HTTP lookups such as user-credential-check) are unchanged. They authenticate with HMAC, not a declared security scheme.
- **Re-scaffolding deployed functions is out of scope.**
  - knowdrive-site's functions are `regenerate: false`, and eum pins fngogen 0.6.3.
  - None of them declares a non-bearer scheme, so nothing deployed changes behavior.
  - Each owner picks the change up at their next re-scaffold or pin bump.

## Anti-goals (would make this a failure even if it works)

- **The function admitting a caller the gate refuses.** Reading `scope` would do this: it is whatever the client asked for, and a client_credentials grant's scope is not filtered. That is why the host keeps scope bucketing off (`authorization.go` `AuthorizationChecker.scopeBuckets`).
- **Collapsing alternatives into one AND list.** ogen does this when several alternatives use the same scheme (see Constraints). Relying on it would make the function refuse callers the gate admitted.
- **Changing what the published `/-/openapi` or the host gate sees.** The rewrite is internal to code generation.

## Constraints and facts the design rests on

- **The FAT.**
  - The proxy mints it for every request with an authenticated identity (`kdex-host-manager internal/host/proxy.go`, `reverseProxyHandler`). `aud` is `fatAudienceFor(fn)`, which matches the function's `AUDIENCE` env (`http://<name>.<ns>.svc.cluster.local`).
  - It carries `entitlements` whenever the caller's context had them. `Project` copies the claim and does not apply scope confinement.
  - A caller whose token was issued without the `entitlements` scope produces a FAT with no `entitlements` claim. The gate treats such a caller as holding nothing.
- **How the gate treats each scheme today** (`authorization.go` `GetParsedEntitlements`; `internal/host/proxy_pat_realgate_test.go` ~L42: "nothing in the codebase ever populates an apiKey* bucket"):

  | Alternative declared under | Satisfied at the gate by |
  |---|---|
  | `bearer` | `entitlements`, for every authenticated caller (including API keys turned into a FAT by the bridge) |
  | `oauth2` | `entitlements`, but only for API-key/PAT-bridge callers |
  | `apiKeyCookie` / `apiKeyHeader` / `apiKeyQuery` | never. Declaring one only switches on the PAT bridge for the function (`acceptsAPIKey`), which then authorizes through a `bearer` alternative |
  | `oidc` | never (scope bucketing is off) |

  The gate also requires `functions:<basePath>:read` on every request. Two paths reach a function without the gate:
  - an exchanged FAT (`kdexauth.Exchange`);
  - a `client_credentials` + `resource` token.

  On those paths the function's check is the only one. *(Since host-manager v0.40.4 both mints check `functions:<basePath>:read` too, and since fngogen#34 so does the function: see "Function grant (fngogen#34)" below.)*
- **Anonymous requests get no FAT.** The proxy deletes `Authorization`.
  - A function's ops reach anonymous callers only when they declare `security: []` (no auth) or include an empty alternative `{}` (optional auth).
  - At the gate, an empty alternative is a requirement with nothing to satisfy. Anonymous reach to the function as a whole still needs `functions:<basePath>:read` from the host's anonymous set, as today's public ops already do.
  - The host never injects `ANONYMOUS_ENTITLEMENTS` into a function, and the function does not apply the host's anonymous set to op-level requirements. *(Since fngogen#25 the generated function no longer reads `ANONYMOUS_ENTITLEMENTS` at all: nothing in the workspace sets it.)*
- **ogen behavior** (verified 2026-11-01 with `ogen@latest`):
  - An empty alternative `{}` compiles to an always-satisfied requirement.
  - A scheme's security handler returning `ogenerrors.ErrSkipServerSecurity` marks that scheme as not satisfied, so evaluation moves on to the other alternatives. Any other error fails the request immediately.
  - `operationRoles<Scheme>` is ONE list per operation per scheme. `[{bearer:[a]},{bearer:[b,c]}]` yields roles `[a,b,c]`, which the generated handler then checks as one AND. **The generated code must not authorize from ogen's roles.** It must use its own per-operation table of the original alternatives.
- **fngogen already rewrites the spec before ogen runs:** `fngogen --prepare` (`entry-point.sh` line 18, today used for SSE raw handlers). The security rewrite belongs in that step.
- **fngogen already emits per-operation tables** keyed by `METHOD route-pattern` (`entitlementBindings` in `main.go.tmpl`). The requirement table follows the same pattern.
- **fnnodejsgen does not use ogen.** It parses `security` itself into `operationSecurity` (an array of clauses per method) and evaluates clauses in `verifyOperation` (`src/emit/auth.ts`). It extracts a token per scheme today.

## Decided design

### fngogen

1. **Spec rewrite in `--prepare`.** *(Amended by fngogen#25: alternatives holding an apiKey scheme are dropped, not rewritten, and oidc is refused. See "Scheme model since fngogen#25".)*
   - Rewrite every operation's `security`, and any top-level `security`, so that every non-empty alternative becomes `{bearer: [<union of that alternative's requirement strings across its schemes>]}`.
   - Empty alternatives `{}` stay as they are.
   - `components.securitySchemes` is reduced to a single `bearer` (`type: http`, `scheme: bearer`, `bearerFormat: JWT`) whenever any operation still declares security.
   - The original alternatives are captured first for step 2.
   - The prepared spec feeds only ogen and fngogen.
2. **Per-operation requirement table.**
   - Emit `operationRequirements map[string][][]string` into `main.go`, keyed like `entitlementBindings`.
   - Each inner slice is one alternative's union of requirement strings, from the original spec.
   - `{}` alternatives are omitted from the table, because ogen handles them.
3. **One security handler.**
   - `HandleBearer` verifies the JWT as today: JWKS, `aud`, `iss`, required `exp`.
   - It then authorizes on `entitlements` against the operation's alternatives from `operationRequirements`. Placeholder binding applies to each alternative as today.
   - A missing `entitlements` claim is treated as an empty list, not as an error. *(Since fngogen#25: an empty list satisfies only `{}`, as at the gate.)*
   - **On no alternative satisfied, return `ogenerrors.ErrSkipServerSecurity`.** For an op without `{}`, ogen then refuses the call, and the generated error handler answers 403: the token is valid, the caller is not permitted (fngogen#21). For an op with `{}`, the request proceeds without claims.
   - An invalid token (signature, `aud`, `iss`, `exp`) stays a hard error, answered 401.
4. **Delete the other handlers.** Remove `handleApiKey`, `HandleApiKey*`, `HandleOAuth2` and `HandleOpenIdConnect`, the PASETO key fetching (`PASETO_PKS_URL`) and the token-prefix restore. Also remove the `APIKey*Security` / `OAuth2Security` / `OpenIdConnectSecurity` template flags.
5. **Keep** `RequestTokenContextKey` / `RequestTokenFromContext` (the FAT is what `kdexauth.Exchange` forwards) and the verified token's claims under `UserContextKey` (set directly; there is one handler per call, so nothing is merged).
6. **This supersedes the interim fix.** The unpushed interim commit `0ddd4f8` (oauth2/oidc → `entitlements`) stops mattering once those handlers are gone. Its test `TestGenerate_OAuth2ReadsEntitlements` is reworked to assert the new behavior for an oauth2-declared fixture: an `entitlements` token is admitted, and tokens with only `scope` or `scopes` are refused.

### fnnodejsgen

- Same semantics, applied in its own parse/emit step.
- Every clause's token comes from `Authorization: Bearer` and is verified as a JWT. Each non-empty clause is satisfied when `entitlements` hold the union of its requirement strings, and an empty clause admits.
- Remove PASETO verification, `scp`, and per-scheme token extraction. The interim commit `25a5902` is superseded the same way.

### Contract (kdex-crds#28, `FUNCTION_CONTRACT.md`)

Record:
- A generated function's only credential is the FAT in `Authorization: Bearer`, and its only authority is the `entitlements` claim.
- `scp` grants nothing, even though the FAT carries it.
- Declared schemes other than `bearer` are honored by the host, not by the function.
- Operations open to anonymous callers must say so: `security: []`, or an empty alternative `{}`. The host's anonymous set is not applied to op-level requirements by the function.
- Direct in-cluster calls (troubleshooting, load tests) use a confidential client with `allowed-resources` naming the target's `basePath`, through `client_credentials` with `resource=<basePath>`. The client's `entitlements` apply, not the caller's own.
  - Verified on dev 2026-11-01 against knowdb: resource token → 200, host-audience token → 401, no token → 403.
  - infra has moved its recipes to this (`tools/knowdb-search-loadtest/get-token.sh`, client `knowdb-loadtest`).

## Tests the builder must include

- Rewrite unit tests:
  - mixed schemes per alternative are unioned;
  - several alternatives under one scheme stay separate;
  - `{}` is preserved;
  - top-level `security` is handled;
  - `securitySchemes` is reduced;
  - a spec with no security is untouched.
- Generated-function probes (the existing `writeJWTProbeHelpers` style, driving the generated server over HTTP):
  - `[{bearer:[a]},{bearer:[b,c]}]`: holding `a` alone is admitted, holding `b,c` is admitted, holding `b` alone is refused. This pins the anti-goal.
  - `[{}, {bearer:[a]}]`: no token is admitted; a FAT without `a` is admitted, with no claims in context; a FAT with `a` is admitted, with claims in context.
  - An oauth2-only and an apiKey-only fixture: an `entitlements` FAT is admitted. A PASETO in `X-API-TOKEN` / `X-API-Key` / `api_token` with any `scp` is refused.
  - A FAT with no `entitlements` claim on a required op → 403, not 500 (401 before fngogen#21).
  - Placeholder binding (`TestGenerate_BearerBindsRequirementPlaceholders`) still passes.
- fnnodejsgen: emitted-code tests for the same matrix, as far as its test harness allows.

## Related but separate (not in this design)

- **Proxy bug, to be filed against host-manager:** when `Project` or `SignProjected` fails, the proxy neither sets nor deletes `Authorization`, so the caller's own host token reaches the function (`proxy.go` ~L252-271).
- **Lint toolchain:** local `make lint` needs `GOTOOLCHAIN=go1.26.0` under Homebrew Go 1.27.3 with golangci-lint v2.13.2 (kdex-entitlements already bumped to v2.15.0 for this).

## Decided: every scheme is treated the same at the function

*Superseded by fngogen#25: see "Scheme model since fngogen#25" below. apiKey alternatives are now dropped and oidc is refused, so the function no longer admits on alternatives the gate cannot satisfy, except oauth2 for non-bridged callers.*

The function cannot mirror the gate's per-scheme buckets exactly (see the table above): the FAT does not record whether the caller came through the PAT bridge. Two options were weighed.

- **Chosen: scheme-agnostic.** Any non-empty alternative is satisfied when `entitlements` holds the union of its strings.
  - Through the proxy this changes nothing, because the gate decides first.
  - It is looser than the gate only on the two paths that skip the gate, and only for alternatives the gate cannot satisfy (apiKey-only, oidc-only, oauth2 for non-bridged callers). On both paths the token is host-issued and its `entitlements` are host-resolved, so admitting on them is still the host's authority, never the caller's own assertion.
  - No generated function in the fleet declares such alternatives today.
- **Rejected: honor only `bearer` alternatives.** It would refuse every bridged MCP client on an oauth2-only generated operation, which the gate admits. It would also need a special rule so that an operation left with no alternatives refuses everyone instead of becoming unsecured.

## Scheme model since fngogen#25

Ruled 2026-12-19. The function only ever receives FATs. A function's api spec also tells the proxy which credential types to admit. Each scheme name in a requirement means:

| Scheme name in a requirement | Proxy (host-manager gate, today) | Function (generated code) |
|---|---|---|
| `bearer` | checks the strings against the caller's entitlements | checks the strings against the FAT `entitlements` |
| `oauth2` | checks the strings against entitlements, satisfiable only by API-key (PAT-bridge) callers; also publishes RFC 9728 metadata | checks the strings against the FAT `entitlements`, exactly like bearer |
| `apiKeyCookie` / `apiKeyHeader` / `apiKeyQuery` | a marker: "this function accepts API keys", which turns on the PASETO bridge. An alternative containing an apiKey scheme can never be satisfied at the gate, because nothing fills that slot. | ignored: an alternative containing an apiKey scheme is dropped |
| `oidc` (`openIdConnect`) | nothing | refused at admission (and at generation) |

- **Where it lives.** `functionAlternatives` (`cmd/prepare_security.go`) applies the model to one security array. `--prepare` (`bearerOnlySecurity`) rewrites each kept non-empty alternative to `{bearer: <union>}` and drops the apiKey ones. `operationRequirements` builds the table from the same kept alternatives, so a prepared and an unprepared spec give the same table. `{}` and `security: []` stay as they are. Any scheme name other than `bearer`, `oauth2` and the three apiKey names is refused (ruled 2026-12-19): the gate fills no slot for it, so reading it as bearer would admit what the gate refuses.
- **Refusals** (defence in depth: nexus-manager's KDexFunction admission applies the same rules first). Each names the location (`METHOD /path` or `top-level`; admission says `spec.api.paths[/path].method`) and, per alternative, its index; after the location the wording is the same as admission's:
  1. any `oidc` or `openIdConnect` key, anywhere, including the top level when no operation inherits it: `PUT /x security[N]: scheme "oidc" is not supported: a function only receives FATs; use bearer or oauth2`;
  2. an operation whose effective security is non-empty and in which every alternative contains an apiKey scheme (and no `{}`): `PUT /x: every security alternative requires an apiKey scheme, which nothing can satisfy at the gate; add a bearer or oauth2 alternative (an apiKey scheme only marks that the function also accepts API keys)`;
  3. an alternative mixing an apiKey scheme with `bearer` or `oauth2`: `PUT /x security[N]: alternative mixes apiKeyHeader with bearer, which can never be satisfied at the gate; use separate alternatives, e.g. [{bearer: [...]}, {apiKeyHeader: [...]}]`;
  4. any other scheme name, anywhere: `PUT /x security[N]: scheme "Bearer" is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery`. Inside one alternative, scheme names are checked in sorted order, so the first refused name (rule 1 or 4) is the one quoted.
- **The live knowdb shape** `[{bearer: [x]}, {apiKeyHeader: [x]}, {apiKeyQuery: [x]}]` (service-backed, so not generated, but seen by admission) passes, and generates `{bearer: [x]}` only.
- **The stderr warning for scopeless non-bearer alternatives is gone.** A scopeless apiKey alternative used to become "any valid FAT"; it is now dropped, and if it was the operation's only alternative, generation fails (rule 2).
- **"Signed in" apart from "entitled".** `{bearer: []}` requires a token holding at least one entitlement, as at the gate: host-manager's `userEntitlements` files a caller's entitlements under `bearer` only when there is one, and the entitlements checker refuses a scheme whose bucket is absent (no anonymous or base patterns apply at the function). So `authorize` builds the presented set the same way, and a valid token holding none satisfies only `{}`. `{}` is anonymous. On an optional-auth operation (`[{}, {bearer: [a]}]`) a valid token lacking `a` is still admitted through `{}`, as the gate does. The generated `VerifiedTokenContextKey` holds the claims (`jwt.MapClaims`) of any token that verified, whether or not an alternative was satisfied; `UserContextKey` keeps its meaning (an alternative was satisfied). Because ogen discards a skipped security handler's context, `HandleBearer` records the claims on the request's `authOutcome`, and `bindRequestPlaceholders` wraps the request context in `verifiedTokenContext`, which answers `VerifiedTokenContextKey` from it. Neither value is ever logged.

## Calls made by the designer (check these)

- **fnnodejsgen placeholder binding is out of scope.** fnnodejsgen has no `x-entitlement-binding` support today, and nothing in the fleet uses fnnodejsgen. "Behave identically" here covers the credential and scheme handling only. A follow-up issue tracks binding parity.
- **HTTP status codes stay as each generator has them.**
  - fngogen answered 401 for every security failure, through ogen. *Superseded by fngogen#21 (0.8.0):* fngogen now answers 401 for a missing or invalid token and 403 for a valid token that satisfies no alternative, like fnnodejsgen. See "Status codes and runtime behaviour since 0.8.0" below.
  - fnnodejsgen answers 401 for a missing or invalid token and 403 for an entitlements mismatch.
  - The "FAT with no `entitlements` claim" test therefore expects 403 in both generators.
- **The function does not add the gate's `functions:<basePath>:read` identity check.** *(Superseded by fngogen#34: see "Function grant (fngogen#34)" below.)*
  - Adding it could refuse existing gate-bypassing callers whose client holds no such grant, e.g. eum → blobsqlite with resource `/db/v1`.
  - Whether bypass paths should carry that check is a separate follow-up.
- **The release stops at tagging fngogen and fnnodejsgen** (after the quad).
  - Bumping the default adaptor's generator is a separate step on the user's go. The adaptor clusters run is the kdex-knative-deployer chart's (`chart/templates/faas-adaptor.yaml`, then `fngogen:0.1.8`). nexus-manager's `config/faas` copy was never shipped and was removed (kdex-tech/nexus-manager#60). Done 2026-11-04 in knative-deployer v0.1.35.
  - Before that bump, check that no deployed spec declares a non-bearer scheme. The 2026-11-01 audit found none outside knowdb, which is service-backed.
- **The contract update waits for kdex-crds#28.** `FUNCTION_CONTRACT.md` exists only on #28's unmerged branch, which belongs to another session. The required text goes onto #28 as a comment now, and into the file once #28 merges.
- **fngogen lands on `main` independently of fngogen PR #17.** Whichever merges second rebases. The conflicts in `cmd/main.go` are mechanical.

## Left to the builder

- Exact Go and TS names for the table and helpers, and the error messages.
- Whether the rewrite also normalizes a `bearer` scheme that has a different component name.
- How fnnodejsgen's tests exercise the emitted auth (text assertions vs. running the emitted code).
- Version bumps: fngogen minor (behavior change for apiKey/oauth2/oidc declarations), fnnodejsgen minor.

## Status codes and runtime behaviour since 0.8.0

Added after this design, by the fngogen 0.8.0 issues and their quad. fnnodejsgen has none of them yet (parity is tracked under fngogen#33).

- **Denials** (fngogen#21, #23). The generated `SecurityErrorHandler` answers every security error:
  - 401 `{"error_message":"unauthorized"}` for a missing or invalid token. Why verification failed goes to the function's log only, quoted and capped in length, never to the client.
  - 403 `{"error_message":"forbidden"}` for a valid token that satisfies none of an operation's alternatives, on an operation without `{}`. On an operation with `{}`, such a token still proceeds as anonymous, without claims.
  - 503 with `Retry-After` while the host's JWKS has not loaded (below).
- **Startup without the JWKS** (fngogen#28). The function starts even when the host's JWKS is unreachable, because a fatal exit poisons an immutable Knative Revision.
  - Until the JWKS loads, a call presenting a token to a secured operation is answered 503, with `Retry-After` set to the loader's current backoff (1 s, doubling, at most 30 s, each sleep jittered by up to 25%). It is never verify-skipped or served as anonymous.
  - A call without a token to an operation with `{}` or `security: []` is served.
  - A JWKS with no usable public signing key (empty, every key dropped, or larger than 1 MiB) counts as not loaded. On a later refresh it leaves the previous keys in place.
- **Leeway** (fngogen#29). `exp`, `nbf` and `iat` are checked with a leeway of `CLOCK_SKEW_SECONDS`, default 30, at most 300. A negative, unparsable or larger value is logged and replaced by the default. `iat` may not be in the future beyond the leeway. `SHUTDOWN_GRACE_SECONDS` is bounded the same way (default 20, at most 300).
- **Error-handler composition** (fngogen#21, #23, #28). `main.go` applies the author's `ServerOptions()` first and `api.WithErrorHandler(SecurityErrorHandler)` last, so the generated handler answers security errors that reach the error handler. That alone was not "always": when every operation shares a `default` response, ogen v1.27 generates `Handler.NewError` and passes security errors to it instead of the error handler. For those specs `main.go` wraps the author's handler in `securityErrorsFirst`, whose `NewError` writes the same answer as `SecurityErrorHandler` (both use `securityAnswerFor`) through the request's `securityWriter`, then seals the writer so ogen's encoding of the returned value is discarded. The author's `NewError` gets only errors that aren't security errors. Every other error that reaches the error handler goes to `NonSecurityErrorHandler`, a variable in `main.go` that `custom.go` may set, else to ogen's default handler. fngogen refuses to generate a secured function whose hand-written files call `WithErrorHandler`, because that handler would silently stop being called.

### Function grant (fngogen#34)

Added after 0.8.0. host-manager's gate requires `functions:<basePath>:read` on every request to a function, before the operation's requirements (`internal/host/proxy.go` `verifyFunctionAccess`: `VerifyResourceParsedEntitlements("functions", fn.Spec.API.BasePath, held, reqs)`, no verb, so the library's default `read`, whatever the HTTP method). Since host-manager v0.40.4 its token-exchange and `client_credentials` + `resource` mints check the same grant (`functionGrantPermits`, host-manager#332). The generated function now checks it too.

- **Where basePath comes from.** `FUNCTION_BASEPATH`, which host-manager's deploy sets to `spec.api.basePath` and forwards to the function's container like `AUDIENCE`. The FAT doesn't carry it (`aud` is the Knative URL) and the generated spec doesn't either (its paths are full paths). A generation-time constant would go stale for `regenerate: false` functions. A secured function exits at startup without it, as without `AUDIENCE`.
- **How it is checked.** `holdsFunctionGrant` makes the gate's call, `VerifyResourceParsedEntitlements("functions", basePath, held, ∅)`, with the function's checker (no anonymous or base entitlements). So the library builds the grant string, no code in fngogen does, and wildcard and short forms (`functions:read`, `functions:*:read`, `functions:<basePath>:all`) hold it as at the gate. A basePath containing `:` is a library error, answered as a denial as at the gate (the CRD's pattern forbids it anyway).
- **When.** In `authorize`, once per request, after the token verifies and before the alternatives. Only operations with a non-empty alternative verify a token, so `{}`-only and `security: []` operations are unaffected. The grant is not written into `operationRequirements`.
- **Outcome, as at the gate.** A valid token holding entitlements but not the grant is refused with 403 on every operation, including one with `{}`: `authorize` returns `errFunctionGrantMissing`, an error rather than a skipped alternative, so ogen never falls through to `{}`, and `securityAnswerFor` answers it 403 on both the error-handler and the `securityErrorsFirst` path. The gate refuses that caller the same way: it holds a `bearer` bucket, so it is no anonymous caller and the host's anonymous entitlements don't apply to it (entitlements/go v0.7.1 `entitlements.go:441-442`, `:530-536`).
- **The anonymous fallback.** A token holding no entitlement (the claim absent, `null` or `[]`) is the gate's anonymous caller. host-manager files a caller's entitlements under `bearer` only when it holds at least one (`internal/auth/authorization.go:161`), the library counts a caller with no bucket as anonymous (`entitlements.go:441`, `isAnonymousCaller` `:899-909`), and only then grants it the function grant from the host's anonymous entitlements (`entitlements.go:530-536`). Such a FAT reached the function only through that fallback, which the function can't apply (it never receives the anonymous set). So it stays what it was before #34: it holds no grant and satisfies no alternative, and ogen admits it as anonymous through `{}` (no `UserContextKey`, `VerifiedTokenContextKey` set) or refuses it 403 without one (fngogen#25).
  - One divergence predates #34: the function reads a blank string claim (`"  "`) as no entitlement, where the gate's `parseToStringArray` (`internal/auth/context.go:216-217`) keeps it as one empty entitlement, a non-anonymous caller. Such a token is admitted as anonymous through `{}` here and refused at the gate. Host-minted FATs carry an array, so this is not pinned by a probe.
- **Not breaking** for FATs from host-manager v0.40.4 or later: a proxied caller holding any entitlement passed the gate only by holding the grant, and the FAT's `entitlements` are the ones the gate checked (`Project` copies the enriched claim); exchanged and `client_credentials` FATs are minted only for subjects holding it. Behind an older host-manager, a `client_credentials` or exchanged FAT for a client without the grant (the eum → blobsqlite `/db/v1` case above) is now refused.
- **Tests.** `TestGenerate_FunctionGrant`: the probe matrix on the optional-auth fixture (including 403 for a token without the grant on the `{}` operation, and anonymous admission for absent, `null` and empty claims), a structural check that `main.go` checks the grant in one place and never writes it into the table, and a child-process probe that `NewSecurity` exits without `FUNCTION_BASEPATH`. The default-response probe checks the same 403 through `securityErrorsFirst`. The shared probe helper `mintTestJWT` adds the grant to every non-empty `[]string` `entitlements` claim, as the gate guarantees for a proxied FAT; `signTestJWT` signs claims as given.

### Known limits

- **A revoked key stays trusted while the host is unreachable.** After the JWKS has loaded, keyfunc keeps the last keys when a refresh fails, and logs the failure. A key the host revoked stays trusted until a refresh succeeds. This is inherent to caching the JWKS; there is no maximum staleness.
- **A rotated kid can wait up to a minute.** An unknown kid triggers at most one JWKS fetch per minute. A token signed with a newly rotated key that arrives inside that window, for example right after a forged unknown kid used the fetch, gets 401 until the window passes.
- **The redaction and JWKS helpers are generated into every function.** Moving them into `runtime/kdexauth`, so a security fix ships without regenerating every function, is tracked under fngogen#33.
