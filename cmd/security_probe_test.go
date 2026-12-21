package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The generated function's security, probed: each test generates a fixture
// and runs a probe from testdata/<name>_probe.go.txt inside it, against a test
// JWKS (testdata/jwt_probe_helpers.go.txt). Admitted is the generated stub's
// 500; refused is a 401 or a 403.

// TestGenerate_BearerRequiresExp is kdex-tech/fngogen#13: the generated JWT
// security handlers must reject a token that never expires. golang-jwt v5
// treats `exp` as optional unless required, and reads `exp: 0` as absent. The
// probe drives the generated NewSecurity()/HandleBearer against a test JWKS;
// each token is otherwise valid and satisfies the operation, so a rejection is
// attributable to `exp`. A rejection must be a hard error, never a skip: on an
// operation that also admits anonymous callers, a skip would let a token that
// never expires through. See kdex-tech/fngogen#18.
func TestGenerate_BearerRequiresExp(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "bearer_exp")
}

// TestGenerate_BearerRefusesEmptySub is kdex-tech/fngogen#32: an empty or
// whitespace-only `sub` is never a valid principal (RFC 7519 §4.1.2), so the
// generated security must refuse it as it refuses a missing one: a hard error,
// never a skip that could fall through to an anonymous alternative. Each
// token is otherwise valid and satisfies the operation.
func TestGenerate_BearerRefusesEmptySub(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "bearer_sub")
}

// TestGenerate_StubLogsNoClaims is kdex-tech/fngogen#30: the default.go stub
// of an operation the author hasn't implemented printed the caller's sub and
// every claim on each call, with or without DEBUG. The probe calls one over
// HTTP with a valid FAT carrying PII and checks that nothing of it is written.
func TestGenerate_StubLogsNoClaims(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "stub_claims")
}

// TestGenerate_DebugLogsNoClaimValues is kdex-tech/fngogen#26: with
// DEBUG=true the generated security printed every claim of the FAT and the
// bound request values. Debug output may name claims and binding keys, and
// show the spec's own requirements, but never a value taken from the token or
// the request. Every such value in the probe carries one marker.
func TestGenerate_DebugLogsNoClaimValues(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-placeholders.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "debug_redaction")
}

// TestGenerate_BearerRefreshesJWKSOnUnknownKID is kdex-tech/fngogen#27: when
// the host rotates its signing key, a FAT signed with the new key must be
// accepted at once, not after the next 15-minute refresh. An unknown kid
// triggers a refresh, rate limited so that tokens with made-up kids cannot
// drive fetches of the JWKS: 20 concurrent forged kids drive at most one.
func TestGenerate_BearerRefreshesJWKSOnUnknownKID(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "jwks_rotation")
}

// TestGenerate_BearerForbiddenIs403 is kdex-tech/fngogen#21: the host's denial
// contract tells 401 (authenticate) from 403 (authenticated, not permitted),
// and MCP clients answer a 401 by re-authorizing. A valid FAT that satisfies
// none of the operation's alternatives is a 403; a missing, invalid or expired
// token stays a 401. The probe drives the generated main() over HTTP.
func TestGenerate_BearerForbiddenIs403(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "forbidden")
}

// TestGenerate_BearerStartsWithoutJWKS is kdex-tech/fngogen#28: when the host's
// JWKS is unreachable at startup, the function must start anyway -- a fatal
// exit poisons an immutable Knative Revision -- answer 503 with Retry-After to
// secured calls while it can't verify tokens, and serve them once a background
// retry loads the keys.
func TestGenerate_BearerStartsWithoutJWKS(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "jwks_unavailable")
}

// TestGenerate_BearerEmptyJWKSKeepsKeys is kdex-tech/fngogen#23 and #28: a
// JWKS with no usable key -- empty, without keys, or every key dropped by
// pinJWKS -- is a failed fetch, never a key set. At startup the function keeps
// answering 503; after a good load, a refresh returning such a set leaves the
// keys in place, so valid tokens are still admitted.
func TestGenerate_BearerEmptyJWKSKeepsKeys(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "empty_jwks")
}

// TestGenerate_BearerJWKSBodyCapped: the JWKS response is read up to 1 MiB.
// A larger one is a failed fetch, so the function answers 503 rather than
// buffer whatever the URL returns. See kdex-tech/fngogen#28.
func TestGenerate_BearerJWKSBodyCapped(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "jwks_body_capped")
}

// TestGenerate_BearerRetryAfterFollowsBackoff: while the JWKS is unavailable,
// a 503's Retry-After is the loader's current backoff in seconds (1, 2, 4,
// ... at most 30), not a constant. See kdex-tech/fngogen#28.
func TestGenerate_BearerRetryAfterFollowsBackoff(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "retry_after_backoff")
}

// TestGenerate_JWKSBackoffJitter: replicas that lost the host together must
// not retry in lockstep, so each backoff sleep is jittered within +/-25%.
// See kdex-tech/fngogen#28.
func TestGenerate_JWKSBackoffJitter(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	runProbeFile(t, "jwks_jitter")
	// A host down for a day must not cost a line per retry (about 2,900
	// per replica at the 30s cap): the first failure, then one line per
	// five minutes. See the quad-2 performance review.
	t.Run("failure log throttled", func(t *testing.T) {
		runProbeFile(t, "jwks_log_throttle")
	})
}

// TestGenerate_BearerAuthLogIsQuoted: a refused token's verification detail
// goes to the log, and its text derives from the token. It is logged quoted
// (%q) and capped in length, so no token can forge a log line or flood one.
// jwt v5 echoes little of the token today; the quoting holds whatever a
// future error text carries. See kdex-tech/fngogen#23.
func TestGenerate_BearerAuthLogIsQuoted(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "auth_log_quoted")
}

// TestGenerate_SecurityErrorHandlerComposes is kdex-tech/fngogen#21, #23 and
// #28: an author's error handler must not take the security answers over. A
// forbidden request stays 403, a JWKS outage 503 with Retry-After, and an
// invalid token's 401 body generic, whatever the author's ServerOptions pass;
// every other error reaches the author's NonSecurityErrorHandler.
func TestGenerate_SecurityErrorHandlerComposes(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeComposedErrorCustom(t)
	writeJWTProbeHelpers(t)
	runProbeFile(t, "composed_error_handler")
}

// TestGenerate_BearerClockSkew is kdex-tech/fngogen#29: exp and nbf are
// checked with a leeway (CLOCK_SKEW_SECONDS, default 30s), so a few seconds of
// drift between the host and the function's node doesn't refuse a fresh FAT,
// and iat is validated: not in the future beyond that leeway.
func TestGenerate_BearerClockSkew(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "clock_skew")
}

// TestGenerate_BearerClockSkewBounded is kdex-tech/fngogen#29: an absurd
// CLOCK_SKEW_SECONDS must not turn exp, nbf and iat off. Above 300 seconds,
// negative or unparsable, it falls back to the 30s default; 9223372036 seconds
// overflowed time.Duration into a 292-year leeway.
func TestGenerate_BearerClockSkewBounded(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "clock_skew_bounded")
}

// TestGenerate_BearerHardening is kdex-tech/fngogen#23: a token's alg must be
// one its JWKS key declares (or, for a key declaring none, the one its type
// implies), never none or an HMAC: a symmetric (oct) key in the JWKS verifies
// nothing. And a refused token's 401 says only that: the verification detail
// goes to the log, not to the client. The probe drives the generated main().
func TestGenerate_BearerHardening(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "hardening")
}

// TestGenerate_BearerBindsRequirementPlaceholders is kdex-tech/fngogen#15: the
// generated security must bind each {placeholder} in an operation's
// requirements from the request -- the op's x-entitlement-binding chain, else
// the path parameter of the same name -- before verifying, exactly as the host
// gate does. Unbound, `roles:{key}:update` is a literal that only a held
// wildcard satisfies, so a per-instance grant the host admitted was refused
// here. The probe runs the generated main() against a test JWKS and drives it
// over HTTP, so the wiring in main.go is under test, not just the handler. A
// denial is a 401 or 403; an admitted request reaches the stub and fails 500.
func TestGenerate_BearerBindsRequirementPlaceholders(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-placeholders.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "bearer_placeholder")
}

// TestGenerate_BearerAlternativesStaySeparate is kdex-tech/fngogen#18: each
// security alternative is its own OR branch. ogen merges same-scheme
// alternatives into one AND list (a, b and c), so the generated security
// authorizes from its own table instead, against the FAT's entitlements. The
// probe runs the generated main() and drives it over HTTP.
func TestGenerate_BearerAlternativesStaySeparate(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-alternatives.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "bearer_alternatives")
}

// TestGenerate_OptionalAuth is kdex-tech/fngogen#18. Its probes run against
// one generation of the optional-auth fixture, whose operations are:
// PUT /v1/users/{id} is [{}, {bearer:[a]}], PUT /v1/roles/{key} has no {},
// GET /v1/health is security: []. testdata/optional_auth_server.go.txt wraps
// the generated security, error handler and request binding around a handler
// whose GenV1UsersIDPut answers 500 with "claims=<whether UserContextKey
// carries the token's claims> verified=<whether VerifiedTokenContextKey does>
// sub=<the verified sub>".
//
// Falling through: on an operation that also declares an empty alternative
// ({}), a token that satisfies no other alternative is skipped and the call
// proceeds as anonymous, as it would with no token at all. A token that fails
// verification is still refused. An alternative whose requirement cannot be
// satisfied does not stop the next one from admitting.
//
// Claims out of context: a token that satisfies no alternative is skipped with
// ogen's ErrSkipServerSecurity, so ogen discards the handler's context and the
// call carries no claims; a satisfying token puts its claims on the context.
// That probe calls HandleBearer with the context bindRequestPlaceholders would
// give it.
func TestGenerate_OptionalAuth(t *testing.T) {
	generateFixture(t, "openapi-spec-optional-auth.json")
	writeJWTProbeHelpers(t)
	writeProbeSource(t, "optional_auth_server")

	t.Run("falls through", func(t *testing.T) {
		runProbeFile(t, "optional_auth")
	})
	t.Run("skip keeps claims out of context", func(t *testing.T) {
		runProbeFile(t, "skip_claims")
	})
	// kdex-tech/fngogen#21 must not turn optional auth into a refusal: on an
	// operation that declares {}, a valid token lacking the permission falls
	// through to anonymous (no claims), never 403; without {}, it is 403.
	t.Run("under-entitled token falls through, not 403", func(t *testing.T) {
		runProbeFile(t, "optional_auth_status")
	})
	// kdex-tech/fngogen#25: the handler can tell a verified token from an
	// entitled one. VerifiedTokenContextKey carries the claims of any token
	// that verified, even one admitted only through {}; UserContextKey only
	// those of a token that satisfied an alternative.
	t.Run("verified identity apart from entitlement", func(t *testing.T) {
		runProbeFile(t, "verified_identity")
	})
	// kdex-tech/fngogen#25 (quad 2): the function applies no anonymous
	// entitlement set, whatever ANONYMOUS_ENTITLEMENTS says.
	t.Run("ANONYMOUS_ENTITLEMENTS ignored", func(t *testing.T) {
		runProbeFile(t, "anonymous_entitlements")
	})
	// kdex-tech/fngogen#28 must not open optional auth either: while the JWKS
	// hasn't loaded, a request with no token is served on {} and security: []
	// operations, but one carrying a token to a secured operation is 503,
	// never verify-skipped or downgraded to anonymous.
	t.Run("JWKS unavailable", func(t *testing.T) {
		runProbeFile(t, "optional_auth_no_jwks")
	})
}

// TestGenerate_FunctionGrant is kdex-tech/fngogen#34: besides one of the
// operation's alternatives, a FAT must hold the function grant
// functions:<FUNCTION_BASEPATH>:read, which host-manager's gate requires on
// every request. The optional-auth fixture gives an operation without {}, one
// with {}, and one with security: [], served by the claims-reporting server.
//
// The grant is checked once per request, before the alternatives, not added
// to each of them: the generated table holds only the spec's strings, and
// main.go makes the one grant check the gate makes, with the entitlements
// library's VerifyResourceParsedEntitlements.
func TestGenerate_FunctionGrant(t *testing.T) {
	generateFixture(t, "openapi-spec-optional-auth.json")
	writeJWTProbeHelpers(t)
	writeProbeSource(t, "optional_auth_server")

	src, err := os.ReadFile("cmd/main.go")
	require.NoError(t, err)
	code := withoutComments(t, src)
	assert.Equal(t, 1, strings.Count(code, "VerifyResourceParsedEntitlements"),
		"main.go checks the function grant in exactly one place")
	assert.NotContains(t, code, `"functions:`,
		"the grant is not written into operationRequirements")

	t.Run("grant required", func(t *testing.T) {
		runProbeFile(t, "function_grant")
	})
	t.Run("FUNCTION_BASEPATH required", func(t *testing.T) {
		runProbeFile(t, "function_grant_env")
	})
	t.Run("FUNCTION_BASEPATH must name a grant", func(t *testing.T) {
		runProbeFile(t, "function_grant_basepath")
	})
}

// TestGenerate_ScopelessBearerMatchesGate is kdex-tech/fngogen#25 (quad 2):
// {bearer: []} asks for a valid token holding at least one entitlement, as
// at host-manager's gate, which files a "bearer" bucket only for a caller
// holding one. On [{bearer: []}] a token holding none is 403; on
// [{}, {bearer: []}] it is admitted through {}, verified but not entitled.
// The fixture's operations have the optional-auth fixture's shapes, so its
// claims-reporting server (testdata/optional_auth_server.go.txt) serves it.
func TestGenerate_ScopelessBearerMatchesGate(t *testing.T) {
	generateFixture(t, "openapi-spec-scopeless-bearer.json")
	writeJWTProbeHelpers(t)
	writeProbeSource(t, "optional_auth_server")
	runProbeFile(t, "scopeless_bearer")
}

// TestGenerate_NonBearerSchemesAcceptOnlyTheFAT is kdex-tech/fngogen#18 and
// #25: a spec that declares oauth2 or apiKey security is served by the
// host-minted FAT alone, whose `entitlements` are the only authority. oauth2
// strings are checked exactly like bearer ones. An alternative holding an
// apiKey scheme only tells the proxy to accept API keys, so the function drops
// it: it never widens access, not even a scopeless {apiKeyCookie: []} beside a
// bearer alternative. The apiKey fixtures carry the shape knowdb's functions
// declare: [{bearer: [x]}, {apiKeyHeader: [x]}, {apiKeyQuery: [x]}].
// `scope`/`scopes` claims and the apiKey credential locations are never read.
func TestGenerate_NonBearerSchemesAcceptOnlyTheFAT(t *testing.T) {
	for _, tc := range []struct {
		name, fixture, method string
		need                  []string
	}{
		{"oauth2", "oauth2", "PUT", []string{"users:read", "users:write"}},
		{"apiKey header and query beside bearer (knowdb)", "apikey-header", "PUT", []string{"users:write"}},
		{"scopeless apiKey cookie beside bearer", "apikey-cookie", "PUT", []string{"users:write"}},
		{"apiKey query beside bearer", "apikey-query", "PUT", []string{"users:write"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			generateFixture(t, "openapi-spec-"+tc.fixture+".json")

			src, err := os.ReadFile("cmd/main.go")
			require.NoError(t, err)
			// Code only: a comment may name what the function no longer does.
			code := strings.ToLower(withoutComments(t, src))
			for _, banned := range []string{"paseto", "HandleApiKey", "HandleOAuth2", "HandleOpenIdConnect"} {
				assert.NotContains(t, code, strings.ToLower(banned))
			}

			writeJWTProbeHelpers(t)
			// testdata/non_bearer_probe.go.txt is a fmt template.
			probe := fmt.Sprintf(probeSource(t, "non_bearer_probe"), tc.need, tc.method)
			runProbe(t, "non_bearer", probe)
		})
	}
}
