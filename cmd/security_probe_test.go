package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The generated Go function's security, probed from inside: each test
// generates a fixture and runs a probe from testdata/<name>_probe.go.txt in
// it, against a test JWKS (testdata/jwt_probe_helpers.go.txt).
//
// The authorization decisions a function makes over HTTP -- 401, 403 and 503,
// alternatives, {} and [], placeholder binding, the function grant, token
// validity and leeway, the JWKS lifecycle, no PII in the log -- are pinned
// for every language backend by the conformance suite (conformance/,
// docs/conformance.md). What stays here is Go-specific: the context the
// generated handler sees, the Go runtime's log lines and timings, the
// author's Go hooks, and the generated source itself.

// TestGenerate_DebugLogsNoClaimValues is kdex-tech/fngogen#26: with
// DEBUG=true the generated security printed every claim of the FAT and the
// bound request values. Debug output may name claims and binding keys, and
// show the spec's own requirements, but never a value taken from the token or
// the request. Every such value in the probe carries one marker. The
// conformance suite holds every backend to no value in the log with
// DEBUG=true (placeholder-debug-*); this probe also pins that Go's debug
// output names the claims.
func TestGenerate_DebugLogsNoClaimValues(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-placeholders.json")
	writeJWTProbeHelpers(t)
	runProbeFile(t, "debug_redaction")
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

// TestGenerate_OptionalAuth is kdex-tech/fngogen#18 and #25, from the
// handler's side. Its probes run against one generation of the optional-auth
// fixture, whose operations are: PUT /v1/users/{id} is [{}, {bearer:[a]}],
// PUT /v1/roles/{key} has no {}, GET /v1/health is security: [].
// testdata/optional_auth_server.go.txt wraps the generated security, error
// handler and request binding around a handler whose GenV1UsersIDPut answers
// 500 with "claims=<whether UserContextKey carries the token's claims>
// verified=<whether VerifiedTokenContextKey does> sub=<the verified sub>".
// The HTTP decisions on that fixture are in conformance/cases/optional-auth.json.
func TestGenerate_OptionalAuth(t *testing.T) {
	generateFixture(t, "openapi-spec-optional-auth.json")
	writeJWTProbeHelpers(t)
	writeProbeSource(t, "optional_auth_server")

	// Claims out of context: a token that satisfies no alternative is
	// skipped with ogen's ErrSkipServerSecurity, so ogen discards the
	// handler's context and the call carries no claims; a satisfying token
	// puts its claims on the context. That probe calls HandleBearer with the
	// context bindRequestPlaceholders would give it.
	t.Run("skip keeps claims out of context", func(t *testing.T) {
		runProbeFile(t, "skip_claims")
	})
	// kdex-tech/fngogen#25: the handler can tell a verified token from an
	// entitled one. VerifiedTokenContextKey carries the claims of any token
	// that verified, even one admitted only through {}; UserContextKey only
	// those of a token that satisfied an alternative, and the two are
	// separate maps.
	t.Run("verified identity apart from entitlement", func(t *testing.T) {
		runProbeFile(t, "verified_identity")
	})
}

// TestGenerate_FunctionGrant is kdex-tech/fngogen#34: besides one of the
// operation's alternatives, a FAT must hold the function grant
// functions:<FUNCTION_BASEPATH>:read, which host-manager's gate requires on
// every request. Which tokens it admits where is in the conformance suite
// (conformance/cases/optional-auth.json, grant-*).
//
// The grant is checked once per request, before the alternatives, not added
// to each of them: the generated table holds only the spec's strings, and
// main.go makes the one grant check the gate makes, with the entitlements
// library's VerifyResourceParsedEntitlements. A function without a usable
// FUNCTION_BASEPATH refuses to start.
func TestGenerate_FunctionGrant(t *testing.T) {
	generateFixture(t, "openapi-spec-optional-auth.json")
	writeJWTProbeHelpers(t)

	src, err := os.ReadFile("cmd/main.go")
	require.NoError(t, err)
	code := withoutComments(t, src)
	assert.Equal(t, 1, strings.Count(code, "VerifyResourceParsedEntitlements"),
		"main.go checks the function grant in exactly one place")
	assert.NotContains(t, code, `"functions:`,
		"the grant is not written into operationRequirements")

	t.Run("FUNCTION_BASEPATH required", func(t *testing.T) {
		runProbeFile(t, "function_grant_env")
	})
	t.Run("FUNCTION_BASEPATH must name a grant", func(t *testing.T) {
		runProbeFile(t, "function_grant_basepath")
	})
}

// TestGenerate_NonBearerSchemesAcceptOnlyTheFAT is kdex-tech/fngogen#18 and
// #25: a spec that declares oauth2 or apiKey security is served by the
// host-minted FAT alone. The generated main.go has no handler for any other
// scheme and no PASETO support. What each scheme admits over HTTP is in
// conformance/cases/oauth2.json and apikey-*.json.
func TestGenerate_NonBearerSchemesAcceptOnlyTheFAT(t *testing.T) {
	for _, fixture := range []string{"oauth2", "apikey-header", "apikey-cookie", "apikey-query"} {
		t.Run(fixture, func(t *testing.T) {
			generateFixture(t, "openapi-spec-"+fixture+".json")

			src, err := os.ReadFile("cmd/main.go")
			require.NoError(t, err)
			// Code only: a comment may name what the function no longer does.
			code := strings.ToLower(withoutComments(t, src))
			for _, banned := range []string{"paseto", "HandleApiKey", "HandleOAuth2", "HandleOpenIdConnect"} {
				assert.NotContains(t, code, strings.ToLower(banned))
			}
		})
	}
}
