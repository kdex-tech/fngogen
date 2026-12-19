package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The generator's output for each kind of spec: what fngogen writes, and that
// the result builds. The security behaviour of the generated function is in
// security_probe_test.go.

func Test_run(t *testing.T) {
	tests := []struct {
		name      string
		openapi   string
		targetDir string
	}{
		{name: "default target dir", openapi: "openapi-spec.json"},
		{name: "non-default target dir", openapi: "openapi-spec.json", targetDir: "test"},
		{name: "with content-less response", openapi: "openapi-spec-contentless.json"},
		{name: "with bearer security", openapi: "openapi-spec-bearer.json"},
		{name: "with bearer security 2", openapi: "openapi-spec-bearer-2.json"},
		{name: "with oauth2 security", openapi: "openapi-spec-oauth2.json"},
		{name: "with apiKey security - cookie", openapi: "openapi-spec-apikey-cookie.json"},
		{name: "with apiKey security - header", openapi: "openapi-spec-apikey-header.json"},
		{name: "with apiKey security - query", openapi: "openapi-spec-apikey-query.json"},
		// ogen cannot generate openIdConnect, so this case only works because
		// --prepare rewrites it to bearer first.
		{name: "with openIdConnect security", openapi: "openapi-spec-openIdConnect.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var args []string
			targetDir := "cmd"
			if tt.targetDir != "" {
				args = append(args, "--target", tt.targetDir)
				targetDir = tt.targetDir
			}
			dir := generateFixture(t, tt.openapi, args...)

			assert.FileExists(t, filepath.Join(dir, targetDir, "main.go"))
			assert.FileExists(t, filepath.Join(dir, targetDir, "default.go"))
			assert.FileExists(t, filepath.Join(dir, targetDir, "custom.go"))

			out, err := inDir(dir, "go", "build", "./...").CombinedOutput()
			assert.NoError(t, err, string(out))
		})
	}
}

// TestGenerate_BearerHandlerFlowsRawToken asserts the generated main.go
// stashes the raw inbound bearer token on the context (RFC 8693 token
// exchange support: a downstream handler/Exchange() call reads it back via
// RequestTokenFromContext).
func TestGenerate_BearerHandlerFlowsRawToken(t *testing.T) {
	dir := generateFixture(t, "openapi-spec-bearer.json")

	generated, err := os.ReadFile(filepath.Join(dir, "cmd", "main.go"))
	require.NoError(t, err)
	out := string(generated)

	assert.Contains(t, out, "RequestTokenContextKey ContextKey")
	assert.Contains(t, out, "func RequestTokenFromContext(ctx context.Context) (string, bool)")
	// HandleBearer must put the raw token into the context it returns
	assert.Contains(t, out, "context.WithValue(ctx, RequestTokenContextKey, t.Token)")
}

// TestGenerateFixture_LeavesNoState is kdex-tech/fngogen#22: generation runs
// in a t.TempDir(), never in a hand-numbered ../tmp/tNN shared across runs.
func TestGenerateFixture_LeavesNoState(t *testing.T) {
	repoTmp, err := filepath.Abs("../tmp")
	require.NoError(t, err)
	var dir string
	t.Run("generate", func(t *testing.T) {
		dir = generateFixture(t, "openapi-spec.json")
		assert.FileExists(t, filepath.Join(dir, "cmd", "main.go"))
		assert.False(t, strings.HasPrefix(dir, repoTmp), "generated under the repository's tmp/: %s", dir)
	})
	assert.NoDirExists(t, dir, "the generation outlived its test")
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, filepath.Dir(fixturesDir), filepath.Dir(wd), "the test's directory was not restored")
}

// TestGenerate_SecurityExposesServerOptionsSeam asserts that when a spec
// declares security, generated main.go threads a hand-authored ServerOptions()
// into api.NewServer alongside NewSecurity(), and the never-overwritten
// custom.go scaffold defines that hook (defaulting to nil). This is the seam a
// consumer needs to combine the generated security handler with custom ogen
// ServerOptions such as api.WithMiddleware. Before the fix the security branch
// emitted only NewServer(NewHandler(), NewSecurity()), with nowhere to pass an
// option. See kdex-tech/fngogen#7.
func TestGenerate_SecurityExposesServerOptionsSeam(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	mainSrc, err := os.ReadFile("cmd/main.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.Contains(t, string(mainSrc), "NewSecurity(), serverOptions()...)",
		"generated main.go must thread serverOptions() into NewServer alongside NewSecurity()")
	assert.Contains(t, string(mainSrc), "append([]api.ServerOption{}, ServerOptions()...)",
		"serverOptions() must start from the author's ServerOptions()")
	assert.Contains(t, string(mainSrc), "append(opts, api.WithErrorHandler(SecurityErrorHandler))",
		"serverOptions() must apply the generated error handler last, so it wins")

	customSrc, err := os.ReadFile("cmd/custom.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.Contains(t, string(customSrc), "func ServerOptions() []api.ServerOption",
		"custom.go scaffold must define the hand-authored ServerOptions hook")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// TestGenerate_NoSecurityOmitsServerOptionsSeam guards issue #7's backward-
// compatibility promise: a spec with no security scheme is untouched. main.go
// stays the bare NewServer(NewHandler()) — whose multi-value-return spread is
// the existing options seam — and custom.go gains no ServerOptions hook. See
// kdex-tech/fngogen#7.
func TestGenerate_NoSecurityOmitsServerOptionsSeam(t *testing.T) {
	generateFixture(t, "openapi-spec.json")

	mainSrc, err := os.ReadFile("cmd/main.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.NotContains(t, string(mainSrc), "ServerOptions",
		"non-security main.go must not reference ServerOptions — the NewHandler() spread is its seam")

	customSrc, err := os.ReadFile("cmd/custom.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.NotContains(t, string(customSrc), "ServerOptions",
		"non-security custom.go scaffold must be unchanged")
}

// TestRun_RefusesAnAuthorErrorHandlerOption: since the generated
// SecurityErrorHandler is applied after ServerOptions(), an author's
// api.WithErrorHandler there would silently stop being called. fngogen fails
// the generation instead, naming the file and NonSecurityErrorHandler. A
// custom.go that sets NonSecurityErrorHandler generates. See
// kdex-tech/fngogen#21.
func TestRun_RefusesAnAuthorErrorHandlerOption(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeComposedErrorCustom(t)
	err := run([]string{"--spec", "openapi-spec.json"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "custom.go")
	assert.Contains(t, err.Error(), "WithErrorHandler")
	assert.Contains(t, err.Error(), "NonSecurityErrorHandler")

	const hooked = `package main

import (
	"context"
	"net/http"

	"function/api"
)

func NewHandler() api.Handler { return &defaultHandler{} }

func ServerOptions() []api.ServerOption { return nil }

func init() {
	NonSecurityErrorHandler = func(_ context.Context, w http.ResponseWriter, _ *http.Request, _ error) {
		w.WriteHeader(http.StatusTeapot)
	}
}
`
	require.NoError(t, os.WriteFile("cmd/custom.go", []byte(hooked), 0644))
	require.NoError(t, run([]string{"--spec", "openapi-spec.json"}))
	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// writeComposedErrorCustom replaces the generated function's custom.go with
// testdata/composed_error_custom.go.txt: an author's custom.go that sets
// NonSecurityErrorHandler and also passes its own api.WithErrorHandler
// through ServerOptions, delegating to ogen's default handler as such a
// handler typically does.
func writeComposedErrorCustom(t *testing.T) {
	t.Helper()
	require.NoError(t, os.WriteFile("cmd/custom.go", []byte(probeSource(t, "composed_error_custom")), 0644))
}

// TestGenerate_SSEBuilds is kdex-tech/fngogen#9: a spec declaring
// text/event-stream responses -- typed and untyped -- must generate a function
// that builds. The prepared spec routes those operations to ogen's
// RawHandler, which main.go must pass to api.NewServer, and whose constructor
// lives in its own never-overwritten custom_raw.go.
func TestGenerate_SSEBuilds(t *testing.T) {
	generateFixture(t, "openapi-spec-sse.json")

	mainSrc, err := os.ReadFile("cmd/main.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.Contains(t, string(mainSrc), "api.NewServer(NewHandler(), NewRawHandler())")

	defaultSrc, err := os.ReadFile("cmd/default.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.Contains(t, string(defaultSrc), "var _ api.RawHandler = (*defaultRawHandler)(nil)")

	customRawSrc, err := os.ReadFile("cmd/custom_raw.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.Contains(t, string(customRawSrc), "func NewRawHandler() api.RawHandler")
	// Go source is rendered verbatim: the example's channel receives must not
	// be HTML-escaped into "&lt;-".
	assert.Contains(t, string(customRawSrc), "case <-ctx.Done():")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// TestGenerate_SSEWithSecurityBuilds covers the raw handler alongside the
// generated security handler and the ServerOptions seam (#7).
func TestGenerate_SSEWithSecurityBuilds(t *testing.T) {
	generateFixture(t, "openapi-spec-sse-bearer.json")

	mainSrc, err := os.ReadFile("cmd/main.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.Contains(t, string(mainSrc), "api.NewServer(NewHandler(), NewRawHandler(), NewSecurity(), serverOptions()...)")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// TestGenerate_SSEStreamsLiveAndIsGated drives the generated SSE function over
// HTTP: an operation implemented the way custom_raw.go's example shows must be
// security-gated and deliver each event as it is written, not at stream end.
// The ogen bump that changes ogenVersion runs this too, so it guards against an
// ogen release that stops
// running security before raw handlers or breaks flushing through its
// response-writer wrapper. See kdex-tech/fngogen#9.
func TestGenerate_SSEStreamsLiveAndIsGated(t *testing.T) {
	generateFixture(t, "openapi-spec-sse-bearer.json")
	runProbeFile(t, "sse")
}

// TestGenerate_NoSSEOmitsRawHandler guards #9's backward compatibility: a spec
// with no event-stream response generates exactly as before.
func TestGenerate_NoSSEOmitsRawHandler(t *testing.T) {
	generateFixture(t, "openapi-spec.json")

	mainSrc, err := os.ReadFile("cmd/main.go")
	if !assert.NoError(t, err) {
		return
	}
	assert.NotContains(t, string(mainSrc), "RawHandler")
	assert.NoFileExists(t, "cmd/custom_raw.go")
}

// TestGenerate_ValueTypeResultBuilds is kdex-tech/fngogen#10: ogen renders a
// single binary response as a struct value (`(api.XxxOK, error)`), for which
// the default stub's `return nil, ...` does not compile. The stub must return
// the zero value of whatever the result type is.
func TestGenerate_ValueTypeResultBuilds(t *testing.T) {
	generateFixture(t, "openapi-spec-binary.json")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// TestGenerate_LargeNumbersBuild: a spec --prepare re-encodes keeps int64's
// bounds exact, so ogen accepts them and the function builds. Rounded through
// float64, the maximum became 9223372036854776000 and ogen failed with "value
// out of range". See TestPrepareSpec_KeepsLargeNumbersExact.
func TestGenerate_LargeNumbersBuild(t *testing.T) {
	generateFixture(t, "openapi-spec-large-numbers.json")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// TestGenerate_FreeFormSchemasBuild is kdex-tech/fngogen#31: ogen renders a
// free-form schema ({}) as jx.Raw, and a date-time or uuid body as time.Time
// or uuid.UUID, in the Handler signatures default.go's stubs copy. The stubs
// must import those packages, or the function doesn't compile.
func TestGenerate_FreeFormSchemasBuild(t *testing.T) {
	generateFixture(t, "openapi-spec-freeform.json")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

// TestGenerate_SharedDefaultResponseSecurityErrorsWin: a default response
// shared by every operation makes ogen add "convenient errors", a
// Handler.NewError(ctx, err) *<Schema>StatusCode, whose stub must return a
// status-code value (kdex-tech/fngogen#31). ogen v1.27 then answers security
// errors through NewError, not the server's error handler. main.go wraps the
// author's handler so that security errors still get exactly
// SecurityErrorHandler's answer -- 401, 403, 503 with Retry-After, generic
// bodies -- and never reach the author's NewError, which here echoes
// err.Error(); every other error still does. See kdex-tech/fngogen#21, #23
// and #28.
func TestGenerate_SharedDefaultResponseSecurityErrorsWin(t *testing.T) {
	generateFixture(t, "openapi-spec-default-response.json")

	// The scaffolded custom.go, with the NewError stub, builds.
	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
	mainSrc, err := os.ReadFile("cmd/main.go")
	require.NoError(t, err)
	assert.Contains(t, string(mainSrc), "api.NewServer(securityErrorsFirst{NewHandler()}, NewSecurity(), serverOptions()...)")

	require.NoError(t, os.WriteFile("cmd/custom.go", []byte(probeSource(t, "default_response_custom")), 0644))
	writeJWTProbeHelpers(t)
	runProbeFile(t, "default_response")
}

// TestGenerate_NoDefaultResponseOmitsSecurityErrorsFirst: without a shared
// default response there is no NewError, and main.go passes the author's
// handler to api.NewServer as before.
func TestGenerate_NoDefaultResponseOmitsSecurityErrorsFirst(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	mainSrc, err := os.ReadFile("cmd/main.go")
	require.NoError(t, err)
	code := withoutComments(t, mainSrc)
	assert.NotContains(t, code, "securityErrorsFirst")
	assert.NotContains(t, code, "securityWriter")
}

// TestGenerate_EnvSecondsBounded: SHUTDOWN_GRACE_SECONDS and
// CLOCK_SKEW_SECONDS are read by one envSeconds helper, generated with or
// without security, which range-checks the seconds before converting them to
// a time.Duration. See kdex-tech/fngogen#29.
func TestGenerate_EnvSecondsBounded(t *testing.T) {
	generateFixture(t, "openapi-spec.json")
	runProbeFile(t, "env_seconds")
}

// generatedFiles are the cmd/ files fngogen writes for an SSE spec: every file
// that imports the ogen package.
var generatedFiles = []string{"cmd/main.go", "cmd/default.go", "cmd/custom.go", "cmd/custom_raw.go"}

func readGenerated(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range generatedFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		out[f] = string(b)
	}
	return out
}

// TestGenerate_APIImportDefault pins kdex-tech/fngogen#11's backward
// compatibility: without -api-import every generated file imports
// function/api, exactly as before.
func TestGenerate_APIImportDefault(t *testing.T) {
	generateFixture(t, "openapi-spec-sse-bearer.json")
	for f, src := range readGenerated(t) {
		assert.Contains(t, src, `"function/api"`, f)
	}
}

// TestGenerate_APIImportFlag is #11: with -api-import every generated file --
// including custom_raw.go, which has its own template (#9) -- imports the
// given path, and nothing else in the output changes.
func TestGenerate_APIImportFlag(t *testing.T) {
	generateFixture(t, "openapi-spec-sse-bearer.json")
	want := readGenerated(t)

	const path = "example.com/svc/head/api"
	generateFixture(t, "openapi-spec-sse-bearer.json", "-api-import", path)
	got := readGenerated(t)

	for _, f := range generatedFiles {
		assert.Contains(t, got[f], `"`+path+`"`, f)
		assert.NotContains(t, got[f], `"function/api"`, f)
		// gofmt sorts imports, so the import line may move: compare with it
		// removed from both sides.
		assert.Equal(t, withoutLineContaining(want[f], `"function/api"`), withoutLineContaining(got[f], `"`+path+`"`),
			"%s: only the import path may differ", f)
	}
	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
}

func withoutLineContaining(src, needle string) string {
	var kept []string
	for _, line := range strings.Split(src, "\n") {
		if !strings.Contains(line, needle) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}
