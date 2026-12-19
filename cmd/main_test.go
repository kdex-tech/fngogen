package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain removes the ogen binary ogenBinary built, so the run leaves no
// state behind.
func TestMain(m *testing.M) {
	code := m.Run()
	if ogenBin != "" {
		_ = os.RemoveAll(filepath.Dir(ogenBin))
	}
	os.Exit(code)
}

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

// fixturesDir is test-fixtures/, resolved before any test changes directory.
var fixturesDir = func() string {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return filepath.Join(wd, "..", "test-fixtures")
}()

var (
	ogenBinOnce sync.Once
	ogenBin     string
	ogenBinErr  error
)

// ogenBinary builds, once per test run, the ogen fngogen pins (the tool in
// go.mod), as the image installs it: generation then needs no network.
func ogenBinary(t *testing.T) string {
	t.Helper()
	ogenBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fngogen-ogen-")
		if err != nil {
			ogenBinErr = err
			return
		}
		ogenBin = filepath.Join(dir, "ogen-"+ogenVersion)
		// From the repository, whose go.mod has the ogen tool: the test may
		// already be in a generated module.
		build := inDir(filepath.Dir(fixturesDir), "go", "build", "-o", ogenBin, "github.com/ogen-go/ogen/cmd/ogen")
		if out, err := build.CombinedOutput(); err != nil {
			ogenBinErr = fmt.Errorf("build ogen: %v\n%s", err, out)
		}
	})
	if ogenBinErr != nil {
		t.Fatal(ogenBinErr)
	}
	return ogenBin
}

// generateFixture drives the full ogen + fngogen generation for the named
// fixture of test-fixtures/ into a fresh t.TempDir(), as entry-point.sh does,
// and leaves the test in that directory (t.Chdir, restored on cleanup) so it
// can read the generated files under cmd/. It returns the directory. Only the
// in-process run() needs the chdir; every command runs with cmd.Dir. See
// kdex-tech/fngogen#22.
func generateFixture(t *testing.T, fixture string, runArgs ...string) string {
	t.Helper()
	dir := t.TempDir()
	spec, err := os.ReadFile(filepath.Join(fixturesDir, fixture))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	t.Chdir(dir)

	// The module that owns the head: `function`, or the one -api-import
	// implies, so the generated imports resolve and the result builds.
	module := "function"
	for i, a := range runArgs {
		if a == "-api-import" && i+1 < len(runArgs) {
			module = strings.TrimSuffix(runArgs[i+1], "/api")
		}
	}
	if out, err := inDir(dir, "go", "mod", "init", module).CombinedOutput(); err != nil {
		t.Fatalf("go mod init: %v\n%s", err, out)
	}
	// Mirror entry-point.sh: the spec lands as openapi-spec.json, is prepared
	// for ogen, then the pinned ogen and fngogen run over it, and the module
	// requires the generator's ogen runtime.
	if err := os.WriteFile(filepath.Join(dir, "openapi-spec.json"), spec, 0644); err != nil {
		t.Fatalf("write openapi-spec.json: %v", err)
	}
	if err := run([]string{"--prepare", "--spec", "openapi-spec.json"}); err != nil {
		t.Fatalf("run(--prepare) error = %v", err)
	}
	if out, err := inDir(dir, ogenBinary(t), "--target", "api", "--clean", "openapi-spec.json").CombinedOutput(); err != nil {
		t.Fatalf("ogen: %v\n%s", err, out)
	}
	if err := run(append([]string{"--spec", "openapi-spec.json"}, runArgs...)); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if out, err := inDir(dir, "go", "get", "github.com/ogen-go/ogen@"+ogenVersion).CombinedOutput(); err != nil {
		t.Fatalf("go get ogen: %v\n%s", err, out)
	}
	if out, err := inDir(dir, "go", "mod", "tidy").CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, out)
	}
	return dir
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

func Test_generateSourceFile(t *testing.T) {
	err := generateSourceFile("{{.Name}}", TemplateData{}, "/invalid/path/that/does/not/exist", "out.go", true)
	if err == nil {
		t.Error("Expected error writing to invalid path")
		t.Log("BUG: Expected write to fail but it succeeded")
	}

	// Test template execution failure
	err = generateSourceFile("{{.InvalidMethod}}", TemplateData{}, ".", "out.go", true)
	if err == nil {
		t.Error("Expected error trying to execute invalid template")
	}
}

func Test_prefixType(t *testing.T) {
	// Test basic prefixing
	p := prefixType(&ast.Ident{Name: "context"}, "api")
	if _, ok := p.(*ast.Ident); !ok {
		t.Error("Expected Ident for context")
	}

	p2 := prefixType(&ast.Ident{Name: "MyType"}, "api")
	if sel, ok := p2.(*ast.SelectorExpr); !ok {
		t.Error("Expected SelectorExpr for MyType")
	} else if sel.X.(*ast.Ident).Name != "api" {
		t.Error("Expected X to be api")
	}

	// Make sure we test the case where we can't parse or fallthrough default
	p3 := prefixType(&ast.StarExpr{X: &ast.Ident{Name: "int"}}, "api")
	if star, ok := p3.(*ast.StarExpr); !ok {
		t.Error("Expected StarExpr")
	} else {
		if _, ok := star.X.(*ast.Ident); !ok {
			t.Error("Expected X to remain Ident int")
		}
	}

	// Test array type
	p4 := prefixType(&ast.ArrayType{Elt: &ast.Ident{Name: "User"}}, "api")
	if arr, ok := p4.(*ast.ArrayType); !ok {
		t.Error("Expected ArrayType")
	} else if sel, ok := arr.Elt.(*ast.SelectorExpr); !ok || sel.X.(*ast.Ident).Name != "api" {
		t.Error("Expected element to be api.User")
	}

	// Test selector expr leaves it alone
	p5 := prefixType(&ast.SelectorExpr{X: &ast.Ident{Name: "foo"}, Sel: &ast.Ident{Name: "bar"}}, "api")
	if _, ok := p5.(*ast.SelectorExpr); !ok {
		t.Error("Expected SelectorExpr to remain SelectorExpr")
	}
}

func Test_parseParamsAndStringifyFields(t *testing.T) {
	// Cover the nil inputs
	full, names := parseParams(token.NewFileSet(), nil)
	if full != "" || names != nil {
		t.Error("Expected empty results from nil field list")
	}

	str := stringifyFields(token.NewFileSet(), nil)
	if str != "" {
		t.Error("Expected empty result from nil field list")
	}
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

	probe := `package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"function/api"
)

type streamingHandler struct{ *defaultRawHandler }

func (streamingHandler) GenV1EventsGet(ctx context.Context, w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	for i := 0; i < 3; i++ {
		if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
		}
	}
	return nil
}

type stubSecurity struct{}

func (stubSecurity) HandleBearer(ctx context.Context, _ api.OperationName, t api.Bearer) (context.Context, error) {
	if t.Token != "good" {
		return nil, errors.New("bad token")
	}
	return ctx, nil
}

func TestSSE(t *testing.T) {
	srv, err := api.NewServer(NewHandler(), streamingHandler{&defaultRawHandler{}}, stubSecurity{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: got %d, want 401", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer good")
	start := time.Now()
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if sc.Text() == "data: 0" {
			if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
				t.Fatalf("first event arrived after %v: the stream is buffered", elapsed)
			}
			return
		}
	}
	t.Fatal("no event received")
}
`
	runProbe(t, "sse", probe)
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

// TestGenerate_SharedDefaultResponseBuilds is kdex-tech/fngogen#31: a default
// response shared by every operation makes ogen add "convenient errors", a
// Handler.NewError(ctx, err) *<Schema>StatusCode. Its stub must return a
// status-code value, not an error, and an unimplemented operation must still
// answer 500 through it. The fixture secures one operation, so the generated
// security builds and runs alongside NewError.
//
// KNOWN LIMIT, pinned here: with convenient errors, ogen v1.27 answers
// security errors through Handler.NewError, not the server's error handler,
// so SecurityErrorHandler's 401/403/503 split does not apply: the stub
// answers every refusal 500, without the verification detail. The refusal
// still holds.
func TestGenerate_SharedDefaultResponseBuilds(t *testing.T) {
	generateFixture(t, "openapi-spec-default-response.json")

	if out, err := exec.Command("go", "build", "./...").CombinedOutput(); !assert.NoError(t, err, string(out)) {
		return
	}
	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"function/api"
)

// creator implements the secured POST, so an admitted call answers 204.
type creator struct{ *defaultHandler }

func (creator) GenV1ItemsPost(context.Context, *api.Item) error { return nil }

func TestDefaultResponse(t *testing.T) {
	priv := startTestJWKS(t)
	srv, err := api.NewServer(creator{&defaultHandler{}}, NewSecurity(), serverOptions()...)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(bindRequestPlaceholders(srv))
	t.Cleanup(ts.Close)
	exp := time.Now().Add(time.Hour).Unix()
	for _, tc := range []struct {
		name, method, token string
		want                int
	}{
		{"unsecured, unimplemented", "GET", "", http.StatusInternalServerError},
		{"secured, no token", "POST", "", http.StatusInternalServerError},
		{"secured, lacking the entitlement", "POST", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"x"}, "exp": exp}), http.StatusInternalServerError},
		{"secured, expired", "POST", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"items:write"}, "exp": time.Now().Add(-time.Hour).Unix()}), http.StatusInternalServerError},
		{"secured, admitted", "POST", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"items:write"}, "exp": exp}), http.StatusNoContent},
	} {
		req, err := http.NewRequest(tc.method, ts.URL+"/v1/items", strings.NewReader(` + "`" + `{"id":"i1"}` + "`" + `))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
		if strings.Contains(string(body), "token") || strings.Contains(string(body), "security") {
			t.Errorf("%s: the body echoes the refusal's detail: %s", tc.name, body)
		}
	}
}
`
	runProbe(t, "default_response", probe)
}

func Test_importName(t *testing.T) {
	for path, want := range map[string]string{
		"github.com/go-faster/jx":          "jx",
		"github.com/google/uuid":           "uuid",
		"net/http":                         "http",
		"time":                             "time",
		"github.com/golang-jwt/jwt/v5":     "jwt",
		"gopkg.in/yaml.v3":                 "yaml",
		"github.com/ogen-go/ogen/http":     "http",
		"github.com/MicahParks/keyfunc/v2": "keyfunc",
	} {
		assert.Equal(t, want, importName(path), path)
	}
}

func Test_valueStub(t *testing.T) {
	assert.Equal(t, "&api.ErrorStatusCode{StatusCode: http.StatusInternalServerError}", valueStub("*api.ErrorStatusCode"))
	assert.Equal(t, "new(api.Error)", valueStub("*api.Error"))
	assert.Equal(t, "*new(api.Error)", valueStub("api.Error"))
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

func TestRun_RejectsInvalidAPIImport(t *testing.T) {
	err := run([]string{"--spec", "openapi-spec.json", "-api-import", "example.com/svc/oas"})
	assert.ErrorContains(t, err, "api-import")
}

// TestEntryPoint_APIImportInsideExistingModule drives entry-point.sh the way
// #11's caller does: TARGET_DIR is a subdirectory of an existing module and
// API_IMPORT_PATH names its ogen package. No nested module may be created, the
// enclosing module must build from its root, and the generated head must be
// able to import the module's internal/ packages -- the point of #11.
func TestEntryPoint_APIImportInsideExistingModule(t *testing.T) {
	root := newEntryPointModule(t, "")
	runEntryPoint(t, root, "../test-fixtures/openapi-spec-sse-bearer.json")

	assert.NoFileExists(t, filepath.Join(root, "head", "go.mod"), "the head must not become a nested module")

	require.NoError(t, os.WriteFile(filepath.Join(root, "head", "cmd", "uses_internal.go"), []byte(`package main

import "example.com/svc/internal/greet"

var _ = greet.Hello
`), 0644))
	if out, err := inDir(root, "go", "build", "./...").CombinedOutput(); err != nil {
		t.Fatalf("go build ./... from the module root: %v\n%s", err, out)
	}
}

const entitlementsModule = "github.com/kdex-tech/entitlements/go"

// TestEntryPoint_RaisesEntitlementsToFloor: generated code imports the
// entitlements library, so entry-point.sh must lift a lower pin to its
// ENTITLEMENTS_MIN_VERSION floor (v0.7.0).
func TestEntryPoint_RaisesEntitlementsToFloor(t *testing.T) {
	root := newEntryPointModule(t, "v0.6.0")
	runEntryPoint(t, root, "../test-fixtures/openapi-spec-bearer.json")
	assert.Equal(t, "v0.7.0", entitlementsVersion(t, root))
}

// TestEntryPoint_KeepsEntitlementsAtFloor: a module already at the floor is
// left alone. The never-downgrade branch (a version above the floor) cannot be
// exercised with a real module until a release newer than v0.7.0 exists.
func TestEntryPoint_KeepsEntitlementsAtFloor(t *testing.T) {
	root := newEntryPointModule(t, "v0.7.0")
	runEntryPoint(t, root, "../test-fixtures/openapi-spec-bearer.json")
	assert.Equal(t, "v0.7.0", entitlementsVersion(t, root))
}

// TestEntryPoint_SkipsRaiseForLocalReplace: a module that replaces
// entitlements with a local directory builds whatever that directory holds, so
// no version is there to compare and `go get` would only move the require line
// the replace overrides. entry-point.sh leaves the module alone and says so.
func TestEntryPoint_SkipsRaiseForLocalReplace(t *testing.T) {
	root := newEntryPointModule(t, "v0.6.0")
	// A real v0.7.0 tree, so the generated code builds against the replacement.
	out, err := inDir(root, "go", "mod", "download", "-json", entitlementsModule+"@v0.7.0").Output()
	require.NoError(t, err, string(out))
	var dl struct{ Dir string }
	require.NoError(t, json.Unmarshal(out, &dl))
	if out, err := inDir(root, "go", "mod", "edit", "-replace", entitlementsModule+"="+dl.Dir).CombinedOutput(); err != nil {
		t.Fatalf("go mod edit -replace: %v\n%s", err, out)
	}

	log := runEntryPoint(t, root, "../test-fixtures/openapi-spec-bearer.json")
	assert.Equal(t, "v0.6.0", entitlementsVersion(t, root), "the require line must not move")
	assert.Contains(t, log, "not raising "+entitlementsModule)
}

// TestEntryPoint_SkipsRaiseForVersionedReplace: a replace that names a
// version below the floor is the author's pin, and `go get` would move the
// require line past the replace's left-hand version, so the replace stops
// applying and a fork in its place is silently dropped. entry-point.sh leaves
// the module alone -- but the generated code needs the floor, so it fails with
// a message naming the replacement rather than report a generation that won't
// build as a success. See kdex-tech/fngogen#24.
func TestEntryPoint_FailsForVersionedReplaceBelowFloor(t *testing.T) {
	root := newEntryPointModule(t, "v0.6.0")
	if out, err := inDir(root, "go", "mod", "edit", "-replace", entitlementsModule+"@v0.6.0="+entitlementsModule+"@v0.6.0").CombinedOutput(); err != nil {
		t.Fatalf("go mod edit -replace: %v\n%s", err, out)
	}

	log, err := runEntryPointResult(t, root, "../test-fixtures/openapi-spec-bearer.json")
	require.Error(t, err, "entry-point.sh must fail:\n%s", log)
	assert.Equal(t, "v0.6.0", entitlementsVersion(t, root), "the require line must not move")
	out, lerr := inDir(root, "go", "list", "-m", "-f", "{{with .Replace}}{{.Path}}@{{.Version}}{{end}}", entitlementsModule).CombinedOutput()
	require.NoError(t, lerr, string(out))
	assert.Equal(t, entitlementsModule+"@v0.6.0", strings.TrimSpace(string(out)), "the replace must still apply")
	assert.Contains(t, log, "replaced by "+entitlementsModule+"@v0.6.0")
	assert.Contains(t, log, "below the v0.7.0 floor")
}

// TestEntryPoint_FailsWhenVetFails is kdex-tech/fngogen#24: entry-point.sh
// swallowed go vet's failures, so a generation that vet (or the compiler)
// refuses was reported as a success, recorded as done and never retried. The
// author's custom.go here builds but has a vet finding.
func TestEntryPoint_FailsWhenVetFails(t *testing.T) {
	root := newEntryPointModule(t, "")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "head", "cmd"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "head", "cmd", "custom.go"), []byte(`package main

import (
	"fmt"

	"example.com/svc/head/api"
)

func NewHandler() api.Handler { return &defaultHandler{} }

func ServerOptions() []api.ServerOption { return nil }

func init() { fmt.Printf("%d\n", "not a number") }
`), 0644))

	log, err := runEntryPointResult(t, root, "../test-fixtures/openapi-spec-bearer.json")
	require.Error(t, err, "entry-point.sh must fail when go vet does:\n%s", log)
	assert.Contains(t, log, "go vet")
}

// TestEntryPoint_FailsWhenTheFunctionDoesNotBuild is kdex-tech/fngogen#24: a
// generation whose result does not compile must fail the codegen Job.
func TestEntryPoint_FailsWhenTheFunctionDoesNotBuild(t *testing.T) {
	root := newEntryPointModule(t, "")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "head", "cmd"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "head", "cmd", "custom.go"), []byte(`package main

import "example.com/svc/head/api"

func NewHandler() api.Handler { return &defaultHandler{} }

func ServerOptions() []api.ServerOption { return undefinedOptions }
`), 0644))

	log, err := runEntryPointResult(t, root, "../test-fixtures/openapi-spec-bearer.json")
	require.Error(t, err, "entry-point.sh must fail when the function doesn't build:\n%s", log)
}

// TestEntryPoint_PinsOgen is kdex-tech/fngogen#16: the generated generate.go
// ran ogen@latest, so the same fngogen image emitted different code from day
// to day and every codegen Job looked the latest version up over the network.
// A module that requires no ogen yet is generated by fngogen's pinned ogen.
func TestEntryPoint_PinsOgen(t *testing.T) {
	root := newEntryPointModule(t, "")
	log := runEntryPoint(t, root, "../test-fixtures/openapi-spec.json")

	gen, err := os.ReadFile(filepath.Join(root, "head", "generate.go"))
	require.NoError(t, err)
	assert.Contains(t, string(gen), "github.com/ogen-go/ogen/cmd/ogen@"+ogenVersion+" ")
	assert.NotContains(t, string(gen), "@latest")
	assert.Contains(t, log, "generating with ogen-"+ogenVersion, "the image's pinned binary must generate, offline")
}

// TestEntryPoint_UsesTheModulesOgen is the consumer breakage on
// kdex-tech/fngogen#16: a module that pins an older ogen runtime must be
// generated by that ogen, or the generated handlers don't compile against it
// (v1.27.0 sets middleware.Request.ParamsStruct, which v1.24.0 lacks).
func TestEntryPoint_UsesTheModulesOgen(t *testing.T) {
	root := newEntryPointModule(t, "")
	if out, err := inDir(root, "go", "mod", "edit", "-require", "github.com/ogen-go/ogen@v1.24.0").CombinedOutput(); err != nil {
		t.Fatalf("go mod edit: %v\n%s", err, out)
	}
	runEntryPoint(t, root, "../test-fixtures/openapi-spec.json")

	gen, err := os.ReadFile(filepath.Join(root, "head", "generate.go"))
	require.NoError(t, err)
	assert.Contains(t, string(gen), "github.com/ogen-go/ogen/cmd/ogen@v1.24.0 ")
	assert.Equal(t, "v1.24.0", moduleVersion(t, root, "github.com/ogen-go/ogen"))
}

// TestEntryPoint_RuntimeMatchesTheGenerator is kdex-tech/fngogen#20: a module
// that requires no ogen got the code of the pinned generator but `go mod
// tidy` resolved the newest ogen runtime for it; ogen promises no
// compatibility between the two. The runtime must be the generator's version.
// fngogen is built pinning v1.25.0 here, so the newest release differs.
func TestEntryPoint_RuntimeMatchesTheGenerator(t *testing.T) {
	root := newEntryPointModule(t, "")
	log, err := runEntryPointWith(t, root, "../test-fixtures/openapi-spec.json", "v1.25.0")
	require.NoError(t, err, log)
	gen, err := os.ReadFile(filepath.Join(root, "head", "generate.go"))
	require.NoError(t, err)
	assert.Contains(t, string(gen), "github.com/ogen-go/ogen/cmd/ogen@v1.25.0 ")
	assert.Equal(t, "v1.25.0", moduleVersion(t, root, "github.com/ogen-go/ogen"))
}

// TestEntryPoint_GeneratesOffline is kdex-tech/fngogen#16 and #20 together: with
// the image's pinned ogen binary and a warm module cache, codegen needs no
// network, so it works in an air-gapped cluster. GOPROXY=off makes any
// module lookup fail.
func TestEntryPoint_GeneratesOffline(t *testing.T) {
	root := newEntryPointModule(t, "")
	log, err := runEntryPointWith(t, root, "../test-fixtures/openapi-spec.json", "", "GOPROXY=off", "GOFLAGS=-mod=mod")
	require.NoError(t, err, log)
	assert.Equal(t, ogenVersion, moduleVersion(t, root, "github.com/ogen-go/ogen"))
}

// TestEntryPoint_RunsUnderPOSIXShells is kdex-tech/fngogen#24: the script is
// #!/bin/sh. dash has no `source`, and its echo turns the two characters \n
// of a JSON escape into a newline, which corrupts the spec. The image runs
// busybox ash. Each run leaves nothing in TMPDIR.
func TestEntryPoint_RunsUnderPOSIXShells(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/openapi-spec.json")
	require.NoError(t, err)
	var spec map[string]any
	require.NoError(t, json.Unmarshal(raw, &spec))
	spec["info"].(map[string]any)["description"] = `first line\nsecond line, "quoted", 	 tab`
	escaped, err := json.Marshal(spec)
	require.NoError(t, err)
	require.Contains(t, string(escaped), `\\n`, "the spec must carry a backslash escape")
	specPath := filepath.Join(t.TempDir(), "openapi-spec.json")
	require.NoError(t, os.WriteFile(specPath, escaped, 0644))

	for _, shell := range []string{"dash", "busybox sh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(strings.Fields(shell)[0]); err != nil {
				t.Skipf("%s is not installed", shell)
			}
			root := newEntryPointModule(t, "")
			tmp := t.TempDir()
			log, err := runEntryPointUnder(t, shell, root, specPath, "", "TMPDIR="+tmp)
			require.NoError(t, err, log)
			assert.Contains(t, log, "generating with ogen-"+ogenVersion)
			left, err := os.ReadDir(tmp)
			require.NoError(t, err)
			assert.Empty(t, left, "entry-point.sh left files in TMPDIR")
		})
	}
}

// TestEntryPoint_EnvCannotLowerTheEntitlementsFloor: the caller's .env is
// sourced, so it must not be able to lower ENTITLEMENTS_MIN_VERSION below
// what the generated code needs. See kdex-tech/fngogen#24.
func TestEntryPoint_EnvCannotLowerTheEntitlementsFloor(t *testing.T) {
	root := newEntryPointModule(t, "v0.6.0")
	require.NoError(t, os.WriteFile(filepath.Join(root, ".env"), []byte("ENTITLEMENTS_MIN_VERSION=v0.6.0\nENTITLEMENTS_MODULE=example.com/not-entitlements\n"), 0644))
	log, err := runEntryPointResult(t, root, "../test-fixtures/openapi-spec-bearer.json")
	require.NoError(t, err, log)
	assert.Equal(t, "v0.7.0", entitlementsVersion(t, root))
}

// TestEntryPoint_FailsWhenTheOgenLookupFails is kdex-tech/fngogen#16 and #24:
// `go list` for ogen swallowed every failure and fell back to the pinned
// version, so an unrelated failure changed which ogen generated. Only "not a
// known dependency" falls back; any other failure stops the generation,
// saying why, and leaves nothing in TMPDIR.
func TestEntryPoint_FailsWhenTheOgenLookupFails(t *testing.T) {
	root := newEntryPointModule(t, "")
	goMod := filepath.Join(root, "go.mod")
	src, err := os.ReadFile(goMod)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(goMod, append(src, []byte("\nnot a directive\n")...), 0644))

	tmp := t.TempDir()
	log, err := runEntryPointWith(t, root, "../test-fixtures/openapi-spec.json", "", "TMPDIR="+tmp)
	require.Error(t, err, log)
	assert.Contains(t, log, "entry-point: go list github.com/ogen-go/ogen failed")
	assert.NotContains(t, log, "generating with", "no ogen may run after the lookup failed")
	left, err := os.ReadDir(tmp)
	require.NoError(t, err)
	assert.Empty(t, left, "entry-point.sh left files in TMPDIR")
}

// TestOgenVersion_MatchesGoMod: fngogen's pinned ogen is recorded twice, as
// the tool directive in go.mod (which Dependabot bumps, and the Dockerfile
// installs) and as ogenVersion (which entry-point.sh reads through `fngogen
// --ogen-version`). They must agree. See kdex-tech/fngogen#16.
func TestOgenVersion_MatchesGoMod(t *testing.T) {
	goMod, err := os.ReadFile("../go.mod")
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^tool github\.com/ogen-go/ogen/cmd/ogen$`, string(goMod))
	m := regexp.MustCompile(`(?m)^\s*github\.com/ogen-go/ogen (v\S+)`).FindStringSubmatch(string(goMod))
	require.NotNil(t, m, "go.mod requires no github.com/ogen-go/ogen")
	assert.Equal(t, m[1], ogenVersion, "bump ogenVersion with the ogen tool in go.mod")
}

// TestDockerfile_PinsOgen: the image builds the pinned ogen as
// ogen-<version> from fngogen's own module, so go.sum gates it, never
// @latest, and the build fails when the binary isn't there: the RUN stops at
// the first failing command, refuses an empty version and ends by checking
// the binary. Without that, a failed install left an image that silently fell
// back to `go run ogen@<version>` over the network. See kdex-tech/fngogen#16.
func TestDockerfile_PinsOgen(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile")
	require.NoError(t, err)
	dockerfile := string(raw)
	assert.NotContains(t, dockerfile, "@latest")

	// Each RUN instruction on one line, continuations joined.
	var install string
	for _, line := range strings.Split(strings.ReplaceAll(dockerfile, "\\\n", " "), "\n") {
		if strings.HasPrefix(line, "RUN ") && strings.Contains(line, "OGEN_VERSION") {
			install = strings.TrimPrefix(line, "RUN ")
		}
	}
	require.NotEmpty(t, install, "no RUN installs ogen")
	assert.NotContains(t, install, "go install", "go install pkg@version ignores go.sum")
	assert.True(t, strings.HasPrefix(install, "set -eux;"), "the ogen RUN must stop at the first failure: %s", install)
	assert.Contains(t, install, `OGEN_VERSION="$(go list -m -f '{{.Version}}' github.com/ogen-go/ogen)"`)
	assert.Contains(t, install, `test -n "${OGEN_VERSION}"`)
	assert.Contains(t, install, `go build -mod=readonly -o "/usr/local/bin/ogen-${OGEN_VERSION}" github.com/ogen-go/ogen/cmd/ogen`)
	assert.Regexp(t, `test -x "/usr/local/bin/ogen-\$\{OGEN_VERSION\}"\s*$`, install, "the ogen RUN must end by checking the binary")
}

func moduleVersion(t *testing.T, root, module string) string {
	t.Helper()
	out, err := inDir(root, "go", "list", "-m", "-f", "{{.Version}}", module).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

// TestEntitlementsNeedsRaise drives the floor comparison in entry-point.sh.
// Pre-releases and pseudo-versions of the floor rank below it in semver, though
// sort -V ranks them above.
func TestEntitlementsNeedsRaise(t *testing.T) {
	cases := map[string]bool{
		"v0.6.0":                               true,
		"v0.6.9":                               true,
		"v0.7.0":                               false,
		"v0.7.0-rc.1":                          true,
		"v0.7.0-0.20261101000000-abcdef123456": true,
		"v0.7.1":                               false,
		"v0.10.0":                              false,
	}
	script := mustAbs(t, "../entry-point.sh")
	for version, want := range cases {
		c := exec.Command("bash", "-c", `source "$1" && entitlements_needs_raise "$2" v0.7.0`, "bash", script, version)
		c.Env = append(os.Environ(), "ENTRY_POINT_FUNCTIONS_ONLY=1")
		err := c.Run()
		assert.Equal(t, want, err == nil, version)
	}
}

func inDir(dir, name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.Dir = dir
	return c
}

func entitlementsVersion(t *testing.T, root string) string {
	t.Helper()
	out, err := inDir(root, "go", "list", "-m", "-f", "{{.Version}}", entitlementsModule).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

// newEntryPointModule builds the existing module entry-point.sh runs inside:
// example.com/svc with an internal/ package and an empty head/ directory. When
// entitlementsPin is set, the module pre-requires that entitlements version.
func newEntryPointModule(t *testing.T, entitlementsPin string) string {
	t.Helper()
	root := t.TempDir()
	if out, err := inDir(root, "go", "mod", "init", "example.com/svc").CombinedOutput(); err != nil {
		t.Fatalf("go mod init: %v\n%s", err, out)
	}
	if entitlementsPin != "" {
		if out, err := inDir(root, "go", "mod", "edit", "-require", entitlementsModule+"@"+entitlementsPin).CombinedOutput(); err != nil {
			t.Fatalf("go mod edit: %v\n%s", err, out)
		}
	}
	require.NoError(t, os.MkdirAll(filepath.Join(root, "internal", "greet"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "internal", "greet", "greet.go"),
		[]byte("package greet\n\nfunc Hello() string { return \"hello\" }\n"), 0644))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "head"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".env"), nil, 0644))
	return root
}

// runEntryPoint drives entry-point.sh the way #11's caller does: TARGET_DIR is
// a subdirectory of the module at root and API_IMPORT_PATH names its ogen
// package. fngogen is built into a temp bin dir placed on PATH. It returns the
// script's combined output, and fails the test if the script fails.
func runEntryPoint(t *testing.T, root, specPath string) string {
	t.Helper()
	out, err := runEntryPointResult(t, root, specPath)
	if err != nil {
		t.Fatalf("entry-point.sh: %v\n%s", err, out)
	}
	return out
}

// runEntryPointResult is runEntryPoint for a run that may fail: it returns the
// script's combined output and its error.
func runEntryPointResult(t *testing.T, root, specPath string) (string, error) {
	t.Helper()
	return runEntryPointWith(t, root, specPath, "")
}

// runEntryPointWith is runEntryPointResult with fngogen built to pin ogenPin
// instead of ogenVersion (no image binary is installed for it), and extra
// environment for the script.
func runEntryPointWith(t *testing.T, root, specPath, ogenPin string, env ...string) (string, error) {
	t.Helper()
	return runEntryPointUnder(t, "bash", root, specPath, ogenPin, env...)
}

// runEntryPointUnder is runEntryPointWith with the script run by shell, a
// command line such as "dash" or "busybox sh".
func runEntryPointUnder(t *testing.T, shell, root, specPath, ogenPin string, env ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "fngogen"), ".")
	if ogenPin != "" {
		build.Args = append(build.Args[:2], "-ldflags", "-X main.ogenVersion="+ogenPin, "-o", filepath.Join(bin, "fngogen"), ".")
	}
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fngogen: %v\n%s", err, out)
	}
	// The image installs the pinned ogen as ogen-<version> (see Dockerfile).
	if ogenPin == "" {
		build = exec.Command("go", "build", "-o", filepath.Join(bin, "ogen-"+ogenVersion), "github.com/ogen-go/ogen/cmd/ogen")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build ogen: %v\n%s", err, out)
		}
	}
	spec, err := os.ReadFile(specPath)
	require.NoError(t, err)

	shellArgs := strings.Fields(shell)
	ep := inDir(root, shellArgs[0], append(shellArgs[1:], mustAbs(t, "../entry-point.sh"))...)
	ep.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"WORKDIR="+root,
		"TARGET_DIR=head",
		"API_IMPORT_PATH=example.com/svc/head/api",
		"FUNCTION_API_SPEC="+string(spec),
	)
	ep.Env = append(ep.Env, env...)
	out, err := ep.CombinedOutput()
	return string(out), err
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	require.NoError(t, err)
	return abs
}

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
	probe := `package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/ogen-go/ogen/ogenerrors"

	"function/api"
)

func TestBearerExp(t *testing.T) {
	priv := startTestJWKS(t)
	s := NewSecurity()

	mint := func(exp any, setExp bool) string {
		claims := jwt.MapClaims{"entitlements": []string{"foo", "bar"}}
		if setExp {
			claims["exp"] = exp
		}
		return mintTestJWT(t, priv, claims)
	}
	// The context bindRequestPlaceholders gives the handler for this request.
	ctx := context.WithValue(context.Background(), routeKeyContextKey{}, "PUT /v1/users/{id}")
	ctx = context.WithValue(ctx, bindingContextKey{}, entitlements.Binding{"id": "u1"})

	for _, tc := range []struct {
		name     string
		token    string
		accepted bool
	}{
		{"valid exp", mint(time.Now().Add(time.Hour).Unix(), true), true},
		{"no exp", mint(nil, false), false},
		{"exp 0", mint(0, true), false},
		{"expired", mint(time.Now().Add(-time.Hour).Unix(), true), false},
	} {
		_, err := s.HandleBearer(ctx, "op", api.Bearer{Token: tc.token})
		if got := err == nil; got != tc.accepted {
			t.Errorf("%s: accepted=%v, want %v (err: %v)", tc.name, got, tc.accepted, err)
		}
		if errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
			t.Errorf("%s: an invalid token was skipped, not refused", tc.name)
		}
	}
}
`
	runProbe(t, "bearer_exp", probe)
}

// TestGenerate_BearerRefusesEmptySub is kdex-tech/fngogen#32: an empty or
// whitespace-only `sub` is never a valid principal (RFC 7519 §4.1.2), so the
// generated security must refuse it as it refuses a missing one: a hard error,
// never a skip that could fall through to an anonymous alternative. Each
// token is otherwise valid and satisfies the operation.
func TestGenerate_BearerRefusesEmptySub(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/ogen-go/ogen/ogenerrors"

	"function/api"
)

func TestBearerSub(t *testing.T) {
	priv := startTestJWKS(t)
	s := NewSecurity()
	ctx := context.WithValue(context.Background(), routeKeyContextKey{}, "PUT /v1/users/{id}")
	ctx = context.WithValue(ctx, bindingContextKey{}, entitlements.Binding{"id": "u1"})

	mint := func(sub any) string {
		claims := jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(time.Hour).Unix()}
		claims["sub"] = sub
		return mintTestJWT(t, priv, claims)
	}
	for _, tc := range []struct {
		name     string
		token    string
		accepted bool
	}{
		{"sub", mint("alice"), true},
		{"empty sub", mint(""), false},
		{"blank sub", mint(" \t "), false},
		{"non-string sub", mint(42), false},
	} {
		_, err := s.HandleBearer(ctx, "op", api.Bearer{Token: tc.token})
		if got := err == nil; got != tc.accepted {
			t.Errorf("%s: accepted=%v, want %v (err: %v)", tc.name, got, tc.accepted, err)
		}
		if errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
			t.Errorf("%s: an invalid token was skipped, not refused", tc.name)
		}
	}
}
`
	runProbe(t, "bearer_sub", probe)
}

// TestGenerate_StubLogsNoClaims is kdex-tech/fngogen#30: the default.go stub
// of an operation the author hasn't implemented printed the caller's sub and
// every claim on each call, with or without DEBUG. The probe calls one over
// HTTP with a valid FAT carrying PII and checks that nothing of it is written.
func TestGenerate_StubLogsNoClaims(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestStubClaims(t *testing.T) {
	priv := startTestJWKS(t)
	base := startFunction(t)
	token := mintTestJWT(t, priv, jwt.MapClaims{
		"sub": "sub-pii-7f3a", "email": "pii-7f3a@example.test",
		"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(time.Hour).Unix(),
	})
	req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	out := captureOutput(t, func() { assertAdmitted(t, req, true, "valid FAT") })
	if strings.Contains(out, "pii-7f3a") {
		t.Errorf("the stub wrote the caller's claims: %q", out)
	}
}
`
	runProbe(t, "stub_claims", probe)
}

// TestGenerate_DebugLogsNoClaimValues is kdex-tech/fngogen#26: with
// DEBUG=true the generated security printed every claim of the FAT and the
// bound request values. Debug output may name claims and binding keys, and
// show the spec's own requirements, but never a value taken from the token or
// the request. Every such value in the probe carries one marker.
func TestGenerate_DebugLogsNoClaimValues(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-placeholders.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestDebugRedaction(t *testing.T) {
	t.Setenv("DEBUG", "true")
	priv := startTestJWKS(t)
	mint := func(ents ...string) string {
		return mintTestJWT(t, priv, jwt.MapClaims{
			"sub": "sub-pii-9c1e", "email": "pii-9c1e@example.test",
			"entitlements": ents, "exp": time.Now().Add(time.Hour).Unix(),
		})
	}
	var base string
	out := captureOutput(t, func() {
		base = startFunction(t)
		for _, tc := range []struct {
			name, method, path, header string
			ents                       []string
			admitted                   bool
		}{
			{"admitted", "PUT", "/v1/roles/pii-9c1e", "", []string{"roles:pii-9c1e:update"}, true},
			{"satisfies none", "PUT", "/v1/roles/pii-9c1e", "", []string{"roles:pii-other:update"}, false},
			{"invalid bound value", "POST", "/v1/stores", "pii-9c1e:x", []string{"stores:*:write"}, false},
		} {
			req, err := http.NewRequest(tc.method, base+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+mint(tc.ents...))
			if tc.header != "" {
				req.Header.Set("X-Store-Id", tc.header)
			}
			assertAdmitted(t, req, tc.admitted, "%s", tc.name)
		}
	})
	if !strings.Contains(out, "[DEBUG]") || !strings.Contains(out, "email") {
		t.Fatalf("debug output should name the claims: %q", out)
	}
	if strings.Contains(out, "pii-") {
		t.Errorf("debug output carries a token or request value: %q", out)
	}
}
`
	runProbe(t, "debug_redaction", probe)
}

// TestGenerate_BearerRefreshesJWKSOnUnknownKID is kdex-tech/fngogen#27: when
// the host rotates its signing key, a FAT signed with the new key must be
// accepted at once, not after the next 15-minute refresh. An unknown kid
// triggers a refresh, rate limited so that tokens with made-up kids cannot
// drive fetches of the JWKS.
func TestGenerate_BearerRefreshesJWKSOnUnknownKID(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"

	"function/api"
)

func TestJWKSRotation(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwk := func(kid string, k *ecdsa.PrivateKey) string {
		return fmt.Sprintf(` + "`" + `{"kty":"EC","crv":"P-256","kid":%q,"alg":"ES256","use":"sig","x":%q,"y":%q}` + "`" + `,
			kid, b64(k.X.FillBytes(make([]byte, 32))), b64(k.Y.FillBytes(make([]byte, 32))))
	}
	old, rotated := newKey(), newKey()
	var mu sync.Mutex
	keys := []string{jwk("old", old)}
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, ` + "`" + `{"keys":[%s]}` + "`" + `, strings.Join(keys, ","))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AUDIENCE", "https://fn.example.test")
	t.Setenv("ISSUER", "https://host.example.test")
	t.Setenv("JWKS_URL", srv.URL)
	s := NewSecurity()

	mint := func(kid string, k *ecdsa.PrivateKey) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"sub": "alice", "aud": "https://fn.example.test", "iss": "https://host.example.test",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
			"entitlements": []string{"foo", "bar"},
		})
		tok.Header["kid"] = kid
		signed, err := tok.SignedString(k)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	ctx := context.WithValue(context.Background(), routeKeyContextKey{}, "PUT /v1/users/{id}")
	ctx = context.WithValue(ctx, bindingContextKey{}, entitlements.Binding{"id": "u1"})
	call := func(token string) error {
		_, err := s.HandleBearer(ctx, "op", api.Bearer{Token: token})
		return err
	}

	if err := call(mint("old", old)); err != nil {
		t.Fatalf("token signed with the current key: %v", err)
	}

	mu.Lock()
	keys = []string{jwk("rotated", rotated)}
	mu.Unlock()
	if err := call(mint("rotated", rotated)); err != nil {
		t.Fatalf("token signed with the rotated key: %v", err)
	}

	// The rotation used up the refresh the rate limit allows; made-up kids
	// may queue at most one more.
	before := fetches.Load()
	for i := 0; i < 20; i++ {
		if err := call(mint(fmt.Sprintf("forged-%d", i), newKey())); err == nil {
			t.Fatal("a token with an unknown kid was accepted")
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := fetches.Load() - before; n > 1 {
		t.Errorf("unknown kids drove %d JWKS fetches, want at most 1", n)
	}
}
`
	runProbe(t, "jwks_rotation", probe)
}

// TestGenerate_BearerForbiddenIs403 is kdex-tech/fngogen#21: the host's denial
// contract tells 401 (authenticate) from 403 (authenticated, not permitted),
// and MCP clients answer a 401 by re-authorizing. A valid FAT that satisfies
// none of the operation's alternatives is a 403; a missing, invalid or expired
// token stays a 401. The probe drives the generated main() over HTTP.
func TestGenerate_BearerForbiddenIs403(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestForbidden(t *testing.T) {
	priv := startTestJWKS(t)
	base := startFunction(t)
	exp := time.Now().Add(time.Hour).Unix()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"bad signature", mintTestJWT(t, other, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": exp}), http.StatusUnauthorized},
		{"expired", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(-time.Hour).Unix()}), http.StatusUnauthorized},
		{"malformed entitlements claim", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": 1, "exp": exp}), http.StatusUnauthorized},
		{"lacks the entitlements", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo"}, "exp": exp}), http.StatusForbidden},
		{"no entitlements", mintTestJWT(t, priv, jwt.MapClaims{"exp": exp}), http.StatusForbidden},
		{"holds the entitlements", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": exp}), http.StatusInternalServerError},
	} {
		req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
}
`
	runProbe(t, "forbidden", probe)
}

// TestGenerate_BearerStartsWithoutJWKS is kdex-tech/fngogen#28: when the host's
// JWKS is unreachable at startup, the function must start anyway -- a fatal
// exit poisons an immutable Knative Revision -- answer 503 with Retry-After to
// secured calls while it can't verify tokens, and serve them once a background
// retry loads the keys.
func TestGenerate_BearerStartsWithoutJWKS(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWKSUnavailable(t *testing.T) {
	priv := startTestJWKS(t)
	jwksURL := os.Getenv("JWKS_URL")
	var up atomic.Bool
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			http.Error(w, "host starting", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, jwksURL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(gate.Close)
	t.Setenv("JWKS_URL", gate.URL)

	base := startFunction(t)
	token := mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(time.Hour).Unix()})
	call := func() *http.Response {
		req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}

	resp := call()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("JWKS unavailable: status %d, Retry-After %q; want 503 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
	}

	up.Store(true)
	for deadline := time.Now().Add(15 * time.Second); ; {
		if resp := call(); resp.StatusCode == http.StatusInternalServerError {
			return // the stub: security admitted the call
		} else if time.Now().After(deadline) {
			t.Fatalf("JWKS available again: status %d, want the stub's 500", resp.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
`
	runProbe(t, "jwks_unavailable", probe)
}

// TestGenerate_BearerEmptyJWKSKeepsKeys is kdex-tech/fngogen#23 and #28: a
// JWKS with no usable key -- empty, without keys, or every key dropped by
// pinJWKS -- is a failed fetch, never a key set. At startup the function keeps
// answering 503; after a good load, a refresh returning such a set leaves the
// keys in place, so valid tokens are still admitted.
func TestGenerate_BearerEmptyJWKSKeepsKeys(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"

	"function/api"
)

func TestEmptyJWKS(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	good := fmt.Sprintf(` + "`" + `{"keys":[{"kty":"EC","crv":"P-256","kid":"k","alg":"ES256","use":"sig","x":%q,"y":%q}]}` + "`" + `,
		b64(priv.X.FillBytes(make([]byte, 32))), b64(priv.Y.FillBytes(make([]byte, 32))))
	var served atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(served.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AUDIENCE", "https://fn.example.test")
	t.Setenv("ISSUER", "https://host.example.test")
	t.Setenv("JWKS_URL", srv.URL)

	claims := jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(time.Hour).Unix()}
	token := mintTestJWT(t, priv, claims)
	unknownKID := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub": "alice", "aud": "https://fn.example.test", "iss": "https://host.example.test",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	unknownKID.Header["kid"] = "unknown"
	unknown, err := unknownKID.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), routeKeyContextKey{}, "PUT /v1/users/{id}")
	ctx = context.WithValue(ctx, bindingContextKey{}, entitlements.Binding{"id": "u1"})
	call := func(s *security, token string) error {
		_, err := s.HandleBearer(ctx, "op", api.Bearer{Token: token})
		return err
	}

	unusable := []struct{ name, jwks string }{
		{"empty", ` + "`" + `{"keys":[]}` + "`" + `},
		{"no keys member", ` + "`" + `{}` + "`" + `},
		{"every key dropped", ` + "`" + `{"keys":[{"kty":"oct","kid":"hs","alg":"HS256","k":"c2VjcmV0"}]}` + "`" + `},
	}
	for _, tc := range unusable {
		served.Store(good)
		s := NewSecurity()
		if err := call(s, token); err != nil {
			t.Fatalf("%s: before the refresh: %v", tc.name, err)
		}
		served.Store(tc.jwks)
		// An unknown kid refreshes at once: the rate limit starts armed.
		if err := call(s, unknown); err == nil {
			t.Fatalf("%s: a token with an unknown kid was accepted", tc.name)
		}
		if err := call(s, token); err != nil {
			t.Errorf("%s: after a refresh returning %s, a valid token is refused: %v", tc.name, tc.jwks, err)
		}
	}

	served.Store(unusable[0].jwks)
	base := startFunction(t)
	req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Errorf("empty JWKS at startup: status %d, Retry-After %q; want 503 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}
`
	runProbe(t, "empty_jwks", probe)
}

// TestGenerate_BearerJWKSBodyCapped: the JWKS response is read up to 1 MiB.
// A larger one is a failed fetch, so the function answers 503 rather than
// buffer whatever the URL returns. See kdex-tech/fngogen#28.
func TestGenerate_BearerJWKSBodyCapped(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWKSBodyCapped(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwks := fmt.Sprintf(` + "`" + `{"keys":[{"kty":"EC","crv":"P-256","kid":"k","alg":"ES256","use":"sig","x":%q,"y":%q,"x-pad":%q}]}` + "`" + `,
		b64(priv.X.FillBytes(make([]byte, 32))), b64(priv.Y.FillBytes(make([]byte, 32))), strings.Repeat("a", 1<<20))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwks))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AUDIENCE", "https://fn.example.test")
	t.Setenv("ISSUER", "https://host.example.test")
	t.Setenv("JWKS_URL", srv.URL)
	base := startFunction(t)

	req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(time.Hour).Unix()}))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("JWKS over 1 MiB: status %d, want 503", resp.StatusCode)
	}
}
`
	runProbe(t, "jwks_body_capped", probe)
}

// TestGenerate_BearerRetryAfterFollowsBackoff: while the JWKS is unavailable,
// a 503's Retry-After is the loader's current backoff in seconds (1, 2, 4,
// ... at most 30), not a constant. See kdex-tech/fngogen#28.
func TestGenerate_BearerRetryAfterFollowsBackoff(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestRetryAfterBackoff(t *testing.T) {
	priv := startTestJWKS(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "host starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	t.Setenv("JWKS_URL", down.URL)
	base := startFunction(t)
	token := mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(time.Hour).Unix()})
	retryAfter := func() int {
		req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503", resp.StatusCode)
		}
		n, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if err != nil || n < 1 || n > 30 {
			t.Fatalf("Retry-After %q, want 1 to 30 seconds", resp.Header.Get("Retry-After"))
		}
		return n
	}
	if n := retryAfter(); n > 2 {
		t.Errorf("at startup: Retry-After %d, want the first backoff (at most 2)", n)
	}
	time.Sleep(4500 * time.Millisecond)
	if n := retryAfter(); n < 4 {
		t.Errorf("after two failed retries: Retry-After %d, want the grown backoff (at least 4)", n)
	}
}
`
	runProbe(t, "retry_after_backoff", probe)
}

// TestGenerate_JWKSBackoffJitter: replicas that lost the host together must
// not retry in lockstep, so each backoff sleep is jittered within +/-25%.
// See kdex-tech/fngogen#28.
func TestGenerate_JWKSBackoffJitter(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	probe := `package main

import (
	"testing"
	"time"
)

func TestJitter(t *testing.T) {
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d := jitter(4 * time.Second)
		if d < 3*time.Second || d > 5*time.Second {
			t.Fatalf("jitter(4s) = %s, want 3s to 5s", d)
		}
		seen[d] = true
	}
	if len(seen) < 10 {
		t.Errorf("jitter(4s) took %d distinct values in 200 draws", len(seen))
	}
}
`
	runProbe(t, "jwks_jitter", probe)
}

// TestGenerate_BearerAuthLogIsQuoted: a refused token's verification detail
// goes to the log, and its text derives from the token. It is logged quoted
// (%q) and capped in length, so no token can forge a log line or flood one.
// jwt v5 echoes little of the token today; the quoting holds whatever a
// future error text carries. See kdex-tech/fngogen#23.
func TestGenerate_BearerAuthLogIsQuoted(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAuthLogQuoted(t *testing.T) {
	priv := startTestJWKS(t)
	b64 := base64.RawURLEncoding.EncodeToString
	header := ` + "`" + `{"alg":"ES256\nFORGED: admin logged in` + "`" + ` + strings.Repeat("x", 4096) + ` + "`" + `","kid":"k","typ":"JWT"}` + "`" + `
	forged := b64([]byte(header)) + "." + b64([]byte(` + "`" + `{"sub":"alice"}` + "`" + `)) + "." + b64([]byte("sig"))
	expired := mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(-time.Hour).Unix()})
	var base string
	logs := captureOutput(t, func() {
		base = startFunction(t)
		for _, token := range []string{forged, expired} {
			req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status %d, want 401", resp.StatusCode)
			}
		}
	})
	if !strings.Contains(logs, ` + "`" + `security: GenV1UsersIDPut: "invalid token: token has invalid claims: token is expired` + "`" + `) {
		t.Errorf("the verification detail is not logged quoted: %q", logs)
	}
	for _, line := range strings.Split(logs, "\n") {
		if strings.HasPrefix(line, "FORGED") {
			t.Errorf("a token forged a log line: %q", line)
		}
		if strings.Contains(line, "security: ") && len(line) > 600 {
			t.Errorf("the security log line is %d bytes long, want it capped", len(line))
		}
	}
}
`
	runProbe(t, "auth_log_quoted", probe)
}

// composedErrorCustom is an author's custom.go that sets NonSecurityErrorHandler
// and also passes its own api.WithErrorHandler through ServerOptions,
// delegating to ogen's default handler as such a handler typically does. See
// TestGenerate_SecurityErrorHandlerComposes.
const composedErrorCustom = `package main

import (
	"context"
	"net/http"

	"function/api"

	"github.com/ogen-go/ogen/ogenerrors"
)

func NewHandler() api.Handler { return &defaultHandler{} }

// An author's api.WithErrorHandler, which fngogen 0.8.0 refuses to generate
// over: the generated handler, applied last, replaces it.
func ServerOptions() []api.ServerOption {
	return []api.ServerOption{api.WithErrorHandler(func(ctx context.Context, w http.ResponseWriter, r *http.Request, err error) {
		w.Header().Set("X-Author-Handler", "options")
		ogenerrors.DefaultErrorHandler(ctx, w, r, err)
	})}
}

func init() {
	NonSecurityErrorHandler = func(_ context.Context, w http.ResponseWriter, _ *http.Request, err error) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("author: " + err.Error()))
	}
}
`

// TestGenerate_SecurityErrorHandlerComposes is kdex-tech/fngogen#21, #23 and
// #28: an author's error handler must not take the security answers over. A
// forbidden request stays 403, a JWKS outage 503 with Retry-After, and an
// invalid token's 401 body generic, whatever the author's ServerOptions pass.
func TestGenerate_SecurityErrorHandlerComposes(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")
	require.NoError(t, os.WriteFile("cmd/custom.go", []byte(composedErrorCustom), 0644))

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"function/api"
)

func TestComposedErrorHandler(t *testing.T) {
	priv := startTestJWKS(t)
	serve := func() string {
		srv, err := api.NewServer(NewHandler(), NewSecurity(), serverOptions()...)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(bindRequestPlaceholders(srv))
		t.Cleanup(ts.Close)
		return ts.URL
	}
	do := func(base, token, body string) (*http.Response, string) {
		req, err := http.NewRequest("PUT", base+"/v1/users/u1", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	exp := time.Now().Add(time.Hour).Unix()
	base := serve()

	if resp, body := do(base, mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo"}, "exp": exp}), ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("forbidden: status %d (%s), want 403", resp.StatusCode, body)
	}
	resp, body := do(base, mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(-time.Hour).Unix()}), "")
	if resp.StatusCode != http.StatusUnauthorized || body != ` + "`" + `{"error_message":"unauthorized"}` + "`" + ` {
		t.Errorf("expired: status %d body %s, want 401 with a generic body", resp.StatusCode, body)
	}
	resp, body = do(base, mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": exp}), "{not json")
	if resp.StatusCode != http.StatusTeapot || !strings.HasPrefix(body, "author: ") {
		t.Errorf("undecodable body: status %d body %s, want NonSecurityErrorHandler's 418", resp.StatusCode, body)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "host starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	jwksURL := os.Getenv("JWKS_URL")
	t.Setenv("JWKS_URL", down.URL)
	downBase := serve()
	t.Setenv("JWKS_URL", jwksURL)
	resp, body = do(downBase, mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": exp}), "")
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Errorf("JWKS down: status %d, Retry-After %q (%s), want 503 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
}
`
	runProbe(t, "composed_error_handler", probe)
}

// TestRun_RefusesAnAuthorErrorHandlerOption: since the generated
// SecurityErrorHandler is applied after ServerOptions(), an author's
// api.WithErrorHandler there would silently stop being called. fngogen fails
// the generation instead, naming the file and NonSecurityErrorHandler. A
// custom.go that sets NonSecurityErrorHandler generates. See
// kdex-tech/fngogen#21.
func TestRun_RefusesAnAuthorErrorHandlerOption(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	require.NoError(t, os.WriteFile("cmd/custom.go", []byte(composedErrorCustom), 0644))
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

// TestGenerate_BearerClockSkew is kdex-tech/fngogen#29: exp and nbf are
// checked with a leeway (CLOCK_SKEW_SECONDS, default 30s), so a few seconds of
// drift between the host and the function's node doesn't refuse a fresh FAT,
// and iat is validated: not in the future beyond that leeway.
func TestGenerate_BearerClockSkew(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/ogen-go/ogen/ogenerrors"

	"function/api"
)

func TestClockSkew(t *testing.T) {
	priv := startTestJWKS(t)
	ctx := context.WithValue(context.Background(), routeKeyContextKey{}, "PUT /v1/users/{id}")
	ctx = context.WithValue(ctx, bindingContextKey{}, entitlements.Binding{"id": "u1"})
	at := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	mint := func(claims jwt.MapClaims) string {
		claims["entitlements"] = []string{"foo", "bar"}
		if _, ok := claims["exp"]; !ok {
			claims["exp"] = at(time.Hour)
		}
		return mintTestJWT(t, priv, claims)
	}
	check := func(s *security, name string, claims jwt.MapClaims, accepted bool) {
		t.Helper()
		_, err := s.HandleBearer(ctx, "op", api.Bearer{Token: mint(claims)})
		if got := err == nil; got != accepted {
			t.Errorf("%s: accepted=%v, want %v (err: %v)", name, got, accepted, err)
		}
		if errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
			t.Errorf("%s: an invalid token was skipped, not refused", name)
		}
	}

	s := NewSecurity()
	check(s, "expired inside the leeway", jwt.MapClaims{"exp": at(-20 * time.Second)}, true)
	check(s, "expired beyond the leeway", jwt.MapClaims{"exp": at(-60 * time.Second)}, false)
	check(s, "nbf inside the leeway", jwt.MapClaims{"nbf": at(20 * time.Second)}, true)
	check(s, "nbf beyond the leeway", jwt.MapClaims{"nbf": at(60 * time.Second)}, false)
	check(s, "iat inside the leeway", jwt.MapClaims{"iat": at(20 * time.Second)}, true)
	check(s, "iat beyond the leeway", jwt.MapClaims{"iat": at(60 * time.Second)}, false)

	t.Setenv("CLOCK_SKEW_SECONDS", "5")
	s = NewSecurity()
	check(s, "CLOCK_SKEW_SECONDS=5: expired 20s ago", jwt.MapClaims{"exp": at(-20 * time.Second)}, false)
	check(s, "CLOCK_SKEW_SECONDS=5: expired 2s ago", jwt.MapClaims{"exp": at(-2 * time.Second)}, true)
}
`
	runProbe(t, "clock_skew", probe)
}

// TestGenerate_BearerClockSkewBounded is kdex-tech/fngogen#29: an absurd
// CLOCK_SKEW_SECONDS must not turn exp, nbf and iat off. Above 300 seconds,
// negative or unparsable, it falls back to the 30s default; 9223372036 seconds
// overflowed time.Duration into a 292-year leeway.
func TestGenerate_BearerClockSkewBounded(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"

	"function/api"
)

func TestClockSkewBounded(t *testing.T) {
	priv := startTestJWKS(t)
	ctx := context.WithValue(context.Background(), routeKeyContextKey{}, "PUT /v1/users/{id}")
	ctx = context.WithValue(ctx, bindingContextKey{}, entitlements.Binding{"id": "u1"})
	expiredAgo := func(d time.Duration) string {
		return mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"foo", "bar"}, "exp": time.Now().Add(-d).Unix()})
	}
	for _, tc := range []struct {
		name, skew string
		ago        time.Duration
		accepted   bool
	}{
		{"default: expired beyond 30s", "", time.Minute, false},
		{"default: expired inside 30s", "", 20 * time.Second, true},
		{"9223372036 falls back to the default", "9223372036", time.Hour, false},
		{"9223372037 falls back to the default", "9223372037", 20 * time.Second, true},
		{"301 falls back to the default", "301", 200 * time.Second, false},
		{"300 is accepted", "300", 200 * time.Second, true},
		{"negative falls back to the default", "-5", 20 * time.Second, true},
		{"unparsable falls back to the default", "5m", 200 * time.Second, false},
	} {
		t.Setenv("CLOCK_SKEW_SECONDS", tc.skew)
		s := NewSecurity()
		_, err := s.HandleBearer(ctx, "op", api.Bearer{Token: expiredAgo(tc.ago)})
		if got := err == nil; got != tc.accepted {
			t.Errorf("%s: expired %s ago: accepted=%v, want %v (err: %v)", tc.name, tc.ago, got, tc.accepted, err)
		}
	}
}
`
	runProbe(t, "clock_skew_bounded", probe)
}

// TestGenerate_EnvSecondsBounded: SHUTDOWN_GRACE_SECONDS and
// CLOCK_SKEW_SECONDS are read by one envSeconds helper, generated with or
// without security, which range-checks the seconds before converting them to
// a time.Duration. See kdex-tech/fngogen#29.
func TestGenerate_EnvSecondsBounded(t *testing.T) {
	generateFixture(t, "openapi-spec.json")

	probe := `package main

import (
	"testing"
	"time"
)

func TestEnvSeconds(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", 20 * time.Second},
		{"0", 0},
		{"300", 300 * time.Second},
		{"301", 20 * time.Second},
		{"9223372036", 20 * time.Second},
		{"9223372037", 20 * time.Second},
		{"99999999999999999999", 20 * time.Second},
		{"-1", 20 * time.Second},
		{"20s", 20 * time.Second},
	} {
		t.Setenv("SHUTDOWN_GRACE_SECONDS", tc.value)
		if got := envSeconds("SHUTDOWN_GRACE_SECONDS", 20, 300); got != tc.want {
			t.Errorf("SHUTDOWN_GRACE_SECONDS=%q: %s, want %s", tc.value, got, tc.want)
		}
	}
}
`
	runProbe(t, "env_seconds", probe)
}

// TestGenerate_BearerHardening is kdex-tech/fngogen#23: a token's alg must be
// one its JWKS key declares (or, for a key declaring none, the one its type
// implies), never none or an HMAC: a symmetric (oct) key in the JWKS verifies
// nothing. And a refused token's 401 says only that: the verification detail
// goes to the log, not to the client. The probe drives the generated main().
func TestGenerate_BearerHardening(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestHardening(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	b64 := base64.RawURLEncoding.EncodeToString
	x, y := b64(priv.X.FillBytes(make([]byte, 32))), b64(priv.Y.FillBytes(make([]byte, 32)))
	jwks := fmt.Sprintf(` + "`" + `{"keys":[
		{"kty":"EC","crv":"P-256","kid":"es","alg":"ES256","use":"sig","x":%q,"y":%q},
		{"kty":"EC","crv":"P-256","kid":"noalg","use":"sig","x":%q,"y":%q},
		{"kty":"oct","kid":"hs","alg":"HS256","use":"sig","k":%q},
		{"kty":"oct","kid":"hsnoalg","use":"sig","k":%q}
	]}` + "`" + `, x, y, x, y, b64(secret), b64(secret))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwks))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AUDIENCE", "https://fn.example.test")
	t.Setenv("ISSUER", "https://host.example.test")
	t.Setenv("JWKS_URL", srv.URL)
	base := startFunction(t)

	mint := func(method jwt.SigningMethod, kid string, key any, exp time.Duration) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"sub": "alice", "aud": "https://fn.example.test", "iss": "https://host.example.test",
			"iat": time.Now().Unix(), "exp": time.Now().Add(exp).Unix(),
			"entitlements": []string{"foo", "bar"},
		})
		tok.Header["kid"] = kid
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	do := func(token string) (int, string) {
		req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"ES256, key declares ES256", mint(jwt.SigningMethodES256, "es", priv, time.Hour), http.StatusInternalServerError},
		{"ES256, EC key declares no alg", mint(jwt.SigningMethodES256, "noalg", priv, time.Hour), http.StatusInternalServerError},
		{"HS256 with an oct key declaring HS256", mint(jwt.SigningMethodHS256, "hs", secret, time.Hour), http.StatusUnauthorized},
		{"HS256 with an oct key declaring no alg", mint(jwt.SigningMethodHS256, "hsnoalg", secret, time.Hour), http.StatusUnauthorized},
		{"alg none", mint(jwt.SigningMethodNone, "es", jwt.UnsafeAllowNoneSignatureType, time.Hour), http.StatusUnauthorized},
	} {
		if got, body := do(tc.token); got != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, got, tc.want, body)
		}
	}

	var status int
	var body string
	logs := captureOutput(t, func() {
		status, body = do(mint(jwt.SigningMethodES256, "es", priv, -time.Hour))
	})
	if status != http.StatusUnauthorized {
		t.Errorf("expired: status %d, want 401", status)
	}
	if strings.Contains(body, "expired") || strings.Contains(body, "invalid token") {
		t.Errorf("expired: the 401 body echoes the verification detail: %s", body)
	}
	if !strings.Contains(logs, "expired") {
		t.Errorf("expired: the verification detail is not logged: %q", logs)
	}
}
`
	runProbe(t, "hardening", probe)
}

// TestGenerate_BearerBindsRequirementPlaceholders is kdex-tech/fngogen#15: the
// generated security must bind each {placeholder} in an operation's
// requirements from the request -- the op's x-entitlement-binding chain, else
// the path parameter of the same name -- before verifying, exactly as the host
// gate does. Unbound, `roles:{key}:update` is a literal that only a held
// wildcard satisfies, so a per-instance grant the host admitted was refused
// here. The probe runs the generated main() against a test JWKS and drives it
// over HTTP, so the wiring in main.go is under test, not just the handler. A
// denial is ogen's 401; an admitted request reaches the stub and fails 500.
func TestGenerate_BearerBindsRequirementPlaceholders(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-placeholders.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestBearerPlaceholders(t *testing.T) {
	priv := startTestJWKS(t)
	base := startFunction(t)

	mint := func(ents ...string) string {
		return mintTestJWT(t, priv, jwt.MapClaims{
			"entitlements": ents, "exp": time.Now().Add(time.Hour).Unix(),
		})
	}

	for _, tc := range []struct {
		name     string
		method   string
		path     string
		header   string
		ents     []string
		admitted bool
	}{
		{"per-instance grant", "PUT", "/v1/roles/analysts", "", []string{"roles:analysts:update"}, true},
		{"other instance", "PUT", "/v1/roles/analysts", "", []string{"roles:engineers:update"}, false},
		{"wildcard grant", "PUT", "/v1/roles/analysts", "", []string{"roles:*:update"}, true},
		{"literal placeholder grant", "PUT", "/v1/roles/analysts", "", []string{"roles:{key}:update"}, false},
		{"percent-encoded segment", "PUT", "/v1/roles/a%20b", "", []string{"roles:a b:update"}, true},
		{"two placeholders", "PUT", "/v1/roles/analysts/members/u1", "", []string{"roles:analysts:update", "users:u1:update_roles"}, true},
		{"two placeholders, wrong second", "PUT", "/v1/roles/analysts/members/u1", "", []string{"roles:analysts:update", "users:u2:update_roles"}, false},
		{"declared header source", "POST", "/v1/stores", "vs1", []string{"stores:vs1:write"}, true},
		{"declared query fallback", "POST", "/v1/stores?store=vs1", "", []string{"stores:vs1:write"}, true},
		{"header outranks query", "POST", "/v1/stores?store=vs1", "vs2", []string{"stores:vs1:write"}, false},
		{"unbound fails closed", "POST", "/v1/stores", "", []string{"stores:*:write"}, false},
		{"wildcard value refused", "POST", "/v1/stores", "*", []string{"stores:*:write"}, false},
		// The handler gets the raw value, so the raw value is what is checked.
		{"padded value is another instance", "POST", "/v1/stores?store=vs1%20", "", []string{"stores:vs1:write"}, false},
		{"padded value, its own grant", "POST", "/v1/stores?store=vs1%20", "", []string{"stores:vs1 :write"}, true},
		// Each path segment is decoded exactly once, as the host gate does (#230).
		{"double-encoded percent decoded once", "PUT", "/v1/roles/a%2525", "", []string{"roles:a%25:update"}, true},
		{"double-encoded percent, not twice", "PUT", "/v1/roles/a%2525", "", []string{"roles:a%:update"}, false},
		{"encoded slash stays in the segment", "PUT", "/v1/roles/a%2Fb", "", []string{"roles:a/b:update"}, true},
		// A malformed declaration binds nothing: the same-named path parameter
		// must not stand in for the header the author declared.
		{"malformed binding does not fall back to path", "PUT", "/v1/vaults/v1", "", []string{"vaults:v1:update"}, false},
	} {
		req, err := http.NewRequest(tc.method, base+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+mint(tc.ents...))
		if tc.header != "" {
			req.Header.Set("X-Store-Id", tc.header)
		}
		assertAdmitted(t, req, tc.admitted, "%s: %s %s with %v", tc.name, tc.method, tc.path, tc.ents)
	}
}
`
	runProbe(t, "bearer_placeholder", probe)
}

// TestGenerate_BearerAlternativesStaySeparate is kdex-tech/fngogen#18: each
// security alternative is its own OR branch. ogen merges same-scheme
// alternatives into one AND list (a, b and c), so the generated security
// authorizes from its own table instead, against the FAT's entitlements. The
// probe runs the generated main() and drives it over HTTP; admitted is the
// stub's 500, refused is ogen's 401.
func TestGenerate_BearerAlternativesStaySeparate(t *testing.T) {
	generateFixture(t, "openapi-spec-bearer-alternatives.json")

	writeJWTProbeHelpers(t)
	probe := `package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestBearerAlternatives(t *testing.T) {
	priv := startTestJWKS(t)
	base := startFunction(t)
	exp := time.Now().Add(time.Hour).Unix()
	withEnts := func(ents any) string {
		return mintTestJWT(t, priv, jwt.MapClaims{"entitlements": ents, "exp": exp})
	}

	for _, tc := range []struct {
		name     string
		token    string
		admitted bool
	}{
		{"first alternative", withEnts([]string{"a"}), true},
		{"second alternative", withEnts([]string{"b", "c"}), true},
		{"part of the second alternative", withEnts([]string{"b"}), false},
		{"no entitlements", withEnts([]string{}), false},
		// The claim parses as the host gate's parseToStringArray reads it: a
		// string is ONE entitlement, trimmed, never split on whitespace.
		{"string", withEnts("a"), true},
		{"padded string", withEnts(" a "), true},
		{"whitespace-joined string is one value", withEnts("b c"), false},
		{"blank string", withEnts("  "), false},
		{"padded element", withEnts([]string{" a "}), true},
		{"no entitlements claim", mintTestJWT(t, priv, jwt.MapClaims{"exp": exp}), false},
		// A nil slice marshals as JSON null, as a host-minted FAT for a subject
		// with no grants can carry; it is an empty list, like a missing claim.
		{"null entitlements claim", withEnts(nil), false},
	} {
		req, err := http.NewRequest("PUT", base+"/v1/users/u1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tc.token)
		assertAdmitted(t, req, tc.admitted, "%s", tc.name)
	}
}
`
	runProbe(t, "bearer_alternatives", probe)
}

// TestGenerate_OptionalAuth is kdex-tech/fngogen#18. Both probes run against
// one generation of the optional-auth fixture.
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
	require.NoError(t, os.WriteFile("cmd/optional_auth_server_test.go", []byte(optionalAuthServer), 0644))

	t.Run("falls through", func(t *testing.T) {
		runProbe(t, "optional_auth", optionalAuthProbe)
	})
	t.Run("skip keeps claims out of context", func(t *testing.T) {
		runProbe(t, "skip_claims", skipKeepsClaimsProbe)
	})
	// kdex-tech/fngogen#21 must not turn optional auth into a refusal: on an
	// operation that declares {}, a valid token lacking the permission falls
	// through to anonymous (no claims), never 403; without {}, it is 403.
	t.Run("under-entitled token falls through, not 403", func(t *testing.T) {
		runProbe(t, "optional_auth_status", optionalAuthStatusProbe)
	})
	// kdex-tech/fngogen#28 must not open optional auth either: while the JWKS
	// hasn't loaded, a request with no token is served on {} and security: []
	// operations, but one carrying a token to a secured operation is 503,
	// never verify-skipped or downgraded to anonymous.
	t.Run("JWKS unavailable", func(t *testing.T) {
		runProbe(t, "optional_auth_no_jwks", optionalAuthNoJWKSProbe)
	})
}

// optionalAuthServer is shared by the optional-auth probes: the generated
// security, error handler and request binding around a handler whose
// GenV1UsersIDPut answers 500 with "claims=<whether the context carries the
// token's claims>". The fixture's operations: PUT /v1/users/{id} is
// [{}, {bearer:[a]}], PUT /v1/roles/{key} has no {}, GET /v1/health is
// security: [].
const optionalAuthServer = `package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"function/api"
)

type claimsReporter struct{ *defaultHandler }

func (claimsReporter) GenV1UsersIDPut(ctx context.Context, _ api.OptUser, _ api.GenV1UsersIDPutParams) (*api.User, error) {
	_, has := ctx.Value(UserContextKey).(jwt.MapClaims)
	return nil, fmt.Errorf("claims=%v", has)
}

func startClaimsReporter(t *testing.T) string {
	t.Helper()
	srv, err := api.NewServer(claimsReporter{&defaultHandler{}}, NewSecurity(), serverOptions()...)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(bindRequestPlaceholders(srv))
	t.Cleanup(ts.Close)
	return ts.URL
}

// call sends method path with token (none when empty) and returns the status
// and body.
func call(t *testing.T, method, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}
`

const optionalAuthStatusProbe = `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestOptionalAuthStatus(t *testing.T) {
	priv := startTestJWKS(t)
	base := startClaimsReporter(t)
	exp := time.Now().Add(time.Hour).Unix()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path, token string
		status                    int
		body                      string
	}{
		{"{}: no token", "PUT", "/v1/users/u1", "", http.StatusInternalServerError, "claims=false"},
		{"{}: token lacking a", "PUT", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"x"}, "exp": exp}), http.StatusInternalServerError, "claims=false"},
		{"{}: token with no entitlements claim", "PUT", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"exp": exp}), http.StatusInternalServerError, "claims=false"},
		{"{}: token holding a", "PUT", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"a"}, "exp": exp}), http.StatusInternalServerError, "claims=true"},
		{"{}: bad signature", "PUT", "/v1/users/u1", mintTestJWT(t, other, jwt.MapClaims{"entitlements": []string{"a"}, "exp": exp}), http.StatusUnauthorized, ""},
		{"{}: expired", "PUT", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"a"}, "exp": time.Now().Add(-time.Hour).Unix()}), http.StatusUnauthorized, ""},
		{"no {}: token lacking the permission", "PUT", "/v1/roles/analysts", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"x"}, "exp": exp}), http.StatusForbidden, ""},
		{"no {}: no token", "PUT", "/v1/roles/analysts", "", http.StatusUnauthorized, ""},
	} {
		status, body := call(t, tc.method, base+tc.path, tc.token)
		if status != tc.status || !strings.Contains(body, tc.body) {
			t.Errorf("%s: status %d body %s, want %d with %q", tc.name, status, body, tc.status, tc.body)
		}
	}
}
`

const optionalAuthNoJWKSProbe = `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestOptionalAuthNoJWKS(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "host starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	t.Setenv("AUDIENCE", "https://fn.example.test")
	t.Setenv("ISSUER", "https://host.example.test")
	t.Setenv("JWKS_URL", down.URL)
	base := startClaimsReporter(t)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"a"}, "exp": time.Now().Add(time.Hour).Unix()})
	for _, tc := range []struct {
		name, method, path, token string
		status                    int
		body                      string
	}{
		{"{}: no token is served", "PUT", "/v1/users/u1", "", http.StatusInternalServerError, "claims=false"},
		{"security []: no token is served", "GET", "/v1/health", "", http.StatusInternalServerError, "not implemented"},
		{"{}: a token is 503, not anonymous", "PUT", "/v1/users/u1", token, http.StatusServiceUnavailable, ""},
		{"no {}: a token is 503", "PUT", "/v1/roles/analysts", token, http.StatusServiceUnavailable, ""},
		{"no {}: no token is 401", "PUT", "/v1/roles/analysts", "", http.StatusUnauthorized, ""},
	} {
		status, body := call(t, tc.method, base+tc.path, tc.token)
		if status != tc.status || !strings.Contains(body, tc.body) {
			t.Errorf("%s: status %d body %s, want %d with %q", tc.name, status, body, tc.status, tc.body)
		}
	}
}
`

const optionalAuthProbe = `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestOptionalAuth(t *testing.T) {
	priv := startTestJWKS(t)
	base := startFunction(t)
	exp := time.Now().Add(time.Hour).Unix()
	withEnts := func(ents ...string) string {
		return mintTestJWT(t, priv, jwt.MapClaims{"entitlements": ents, "exp": exp})
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		path     string
		token    string
		admitted bool
	}{
		{"no token", "/v1/users/u1", "", true},
		{"token satisfying nothing", "/v1/users/u1", withEnts("x"), true},
		{"token satisfying the alternative", "/v1/users/u1", withEnts("a"), true},
		{"no entitlements claim", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"exp": exp}), true},
		{"null entitlements claim", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": nil, "exp": exp}), true},
		{"bad signature", "/v1/users/u1", mintTestJWT(t, other, jwt.MapClaims{"entitlements": []string{"a"}, "exp": exp}), false},
		// A malformed claim is an invalid token, refused outright: skipped, it
		// would fall through to the empty alternative.
		{"non-string element", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []any{"a", 1}, "exp": exp}), false},
		{"number claim", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": 1, "exp": exp}), false},
		{"object claim", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": map[string]any{"a": true}, "exp": exp}), false},
		{"bool claim", "/v1/users/u1", mintTestJWT(t, priv, jwt.MapClaims{"entitlements": true, "exp": exp}), false},
		{"second alternative", "/v1/roles/analysts", withEnts("z"), true},
		{"bound first alternative", "/v1/roles/analysts", withEnts("roles:analysts:update"), true},
		{"no entitlements, no empty alternative", "/v1/roles/analysts", withEnts(), false},
	} {
		req, err := http.NewRequest("PUT", base+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		assertAdmitted(t, req, tc.admitted, "%s: PUT %s", tc.name, tc.path)
	}
}
`

const skipKeepsClaimsProbe = `package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/ogen-go/ogen/ogenerrors"

	"function/api"
)

func TestSkipKeepsClaims(t *testing.T) {
	priv := startTestJWKS(t)
	s := NewSecurity()
	call := func(route string, b entitlements.Binding, ents ...string) (context.Context, error) {
		ctx := context.WithValue(context.Background(), routeKeyContextKey{}, route)
		ctx = context.WithValue(ctx, bindingContextKey{}, b)
		token := mintTestJWT(t, priv, jwt.MapClaims{"entitlements": ents, "exp": time.Now().Add(time.Hour).Unix()})
		return s.HandleBearer(ctx, "op", api.Bearer{Token: token})
	}
	const users = "PUT /v1/users/{id}"
	usersBinding := entitlements.Binding{"id": "u1"}

	if _, err := call(users, usersBinding, "x"); !errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
		t.Errorf("unsatisfied: err %v, want ErrSkipServerSecurity", err)
	}

	ctx, err := call(users, usersBinding, "a")
	if err != nil {
		t.Fatalf("satisfied: %v", err)
	}
	claims, ok := ctx.Value(UserContextKey).(jwt.MapClaims)
	if !ok || claims["sub"] != "alice" {
		t.Errorf("satisfied: claims %v, want sub alice", ctx.Value(UserContextKey))
	}

	// An alternative whose placeholder is unbound is not satisfied, and the
	// next alternative still gets its turn.
	const roles = "PUT /v1/roles/{key}"
	if _, err := call(roles, entitlements.Binding{}, "z"); err != nil {
		t.Errorf("unbound first alternative, second satisfied: %v", err)
	}
	if _, err := call(roles, entitlements.Binding{}, "roles:analysts:update"); !errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
		t.Errorf("unbound placeholder: err %v, want ErrSkipServerSecurity", err)
	}

	token := mintTestJWT(t, priv, jwt.MapClaims{"entitlements": []string{"a"}, "exp": time.Now().Add(time.Hour).Unix()})

	// No route key: the request never passed through bindRequestPlaceholders.
	// That is a configuration error, not a skip, so it can never fall through
	// to an empty alternative.
	ctx, err = s.HandleBearer(context.Background(), "op", api.Bearer{Token: token})
	if err == nil || !strings.Contains(err.Error(), "is srv.Handler wrapped, not replaced?") {
		t.Errorf("no route key: err %v, want the wrapped-not-replaced error", err)
	}
	if errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
		t.Errorf("no route key: err %v must not be a skip", err)
	}
	if ctx != nil {
		t.Errorf("no route key: ctx %v, want nil", ctx)
	}

	// A route absent from operationRequirements has no alternative to satisfy.
	// That can only be a generator or configuration defect, so it is logged
	// outside debug, once per route however often it recurs.
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	ctx, err = call("PUT /nope", nil, "a")
	if !errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
		t.Errorf("unknown route: err %v, want ErrSkipServerSecurity", err)
	}
	if ctx != nil {
		t.Errorf("unknown route: ctx %v, want nil", ctx)
	}
	_, _ = call("PUT /nope", nil, "a")
	if n := strings.Count(logs.String(), "PUT /nope"); n != 1 {
		t.Errorf("unknown route: logged %d times, want once: %q", n, logs.String())
	}

	// Every skip returns a nil context, so ogen has nothing of the token's to keep.
	ctx, err = call(users, usersBinding, "x")
	if !errors.Is(err, ogenerrors.ErrSkipServerSecurity) || ctx != nil {
		t.Errorf("unsatisfied: ctx %v err %v, want nil ctx and a skip", ctx, err)
	}
}
`

// TestGenerate_NonBearerSchemesAcceptOnlyTheFAT is kdex-tech/fngogen#18: a spec
// that declares oauth2, openIdConnect or apiKey security is served by the
// host-minted FAT alone, whose `entitlements` are the only authority. The
// requirement strings come from the declaration (oauth2/oidc scopes; an apiKey
// declares none, so any valid FAT is enough), but `scope`/`scopes` claims and
// the apiKey credential locations are never read.
func TestGenerate_NonBearerSchemesAcceptOnlyTheFAT(t *testing.T) {
	for _, tc := range []struct {
		name, fixture, method string
		need                  []string
		apiKey                bool
	}{
		{"oauth2", "oauth2", "PUT", []string{"users:read", "users:write"}, false},
		{"openIdConnect", "openIdConnect", "GET", []string{"email"}, false},
		{"apiKey header", "apikey-header", "PUT", []string{}, true},
		{"apiKey cookie", "apikey-cookie", "PUT", []string{}, true},
		{"apiKey query", "apikey-query", "PUT", []string{}, true},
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
			probe := fmt.Sprintf(`package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestNonBearer(t *testing.T) {
	priv := startTestJWKS(t)
	base := startFunction(t)
	exp := time.Now().Add(time.Hour).Unix()
	need := %#v
	apiKey := %v
	mint := func(extra jwt.MapClaims) string {
		extra["exp"] = exp
		return mintTestJWT(t, priv, extra)
	}
	do := func(token string, mutate func(*http.Request)) *http.Request {
		req, err := http.NewRequest(%q, base+"/v1/users/u1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if mutate != nil {
			mutate(req)
		}
		return req
	}

	assertAdmitted(t, do(mint(jwt.MapClaims{"entitlements": need}), nil), true, "FAT holding the declared strings")
	if !apiKey {
		assertAdmitted(t, do(mint(jwt.MapClaims{"entitlements": []string{"other"}}), nil), false, "FAT lacking them")
		assertAdmitted(t, do(mint(jwt.MapClaims{"scope": strings.Join(need, " ")}), nil), false, "scope claim only")
		assertAdmitted(t, do(mint(jwt.MapClaims{"scopes": need}), nil), false, "scopes claim only")
	}

	assertAdmitted(t, do("", func(r *http.Request) { r.Header.Set("X-API-TOKEN", "v4.public.x") }), false, "X-API-TOKEN header")
	assertAdmitted(t, do("", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "X-API-TOKEN", Value: "v4.public.x"}) }), false, "X-API-TOKEN cookie")
	assertAdmitted(t, do("", func(r *http.Request) { r.URL.RawQuery = "api_token=v4.public.x" }), false, "api_token query")
}
`, tc.need, tc.apiKey, tc.method)
			runProbe(t, "non_bearer", probe)
		})
	}
}

// withoutComments returns the Go source src as its tokens, space-separated,
// with every comment dropped; string literals are kept whole.
func withoutComments(t *testing.T, src []byte) string {
	t.Helper()
	fset := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fset.AddFile("main.go", -1, len(src)), src, func(pos token.Position, msg string) {
		t.Fatalf("scan %s: %s", pos, msg)
	}, 0)
	var b strings.Builder
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			return b.String()
		}
		if lit == "" {
			lit = tok.String()
		}
		b.WriteString(lit)
		b.WriteByte(' ')
	}
}

func TestWithoutComments(t *testing.T) {
	got := withoutComments(t, []byte("package main\n\n// no paseto here\nvar x = \"// kept\" /* gone */\n"))
	assert.NotContains(t, got, "paseto")
	assert.NotContains(t, got, "gone")
	assert.Contains(t, got, `"// kept"`)
}

// probeTestName matches the declaration of a probe's test function.
var probeTestName = regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)

// runProbe writes src, a test in the generated function's cmd package, to
// cmd/<name>_probe_test.go under the fixture generateFixture left the process
// in, and runs the one test it declares there. Anchoring -run on that name
// keeps a renamed probe from passing as "no tests to run".
func runProbe(t *testing.T, name, src string) {
	t.Helper()
	tests := probeTestName.FindAllStringSubmatch(src, -1)
	require.Len(t, tests, 1, "a probe declares exactly one test")
	require.NoError(t, os.WriteFile("cmd/"+name+"_probe_test.go", []byte(src), 0644))
	out, err := exec.Command("go", "test", "./cmd/", "-run", "^"+tests[0][1]+"$", "-count=1").CombinedOutput()
	assert.NoError(t, err, string(out))
}

// writeJWTProbeHelpers writes, into the generated function's cmd package, the
// test JWKS and token minting that the security probes share: startTestJWKS
// serves a fresh ES256 key and points the generated NewSecurity() at it, and
// mintTestJWT signs a token for that key whose sub, aud, iss and iat are
// valid, so a rejection is attributable to the claims a probe adds.
// startFunction runs the generated main() on a free port, and assertAdmitted
// sends a request to it and checks whether security let it through.
func writeJWTProbeHelpers(t *testing.T) {
	t.Helper()
	helpers := `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func startTestJWKS(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwks := fmt.Sprintf(` + "`" + `{"keys":[{"kty":"EC","crv":"P-256","kid":"k","alg":"ES256","use":"sig","x":%q,"y":%q}]}` + "`" + `,
		b64(priv.X.FillBytes(make([]byte, 32))), b64(priv.Y.FillBytes(make([]byte, 32))))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwks))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AUDIENCE", "https://fn.example.test")
	t.Setenv("ISSUER", "https://host.example.test")
	t.Setenv("JWKS_URL", srv.URL)
	return priv
}

func mintTestJWT(t *testing.T, priv *ecdsa.PrivateKey, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": "alice", "aud": "https://fn.example.test", "iss": "https://host.example.test",
		"iat": time.Now().Unix(),
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = "k"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// startFunction runs the generated main() on a free port and returns its base
// URL once it accepts connections. Call startTestJWKS first.
func startFunction(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	t.Setenv("PORT", fmt.Sprint(l.Addr().(*net.TCPAddr).Port))
	go main()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return "http://" + addr
		}
		if time.Now().After(deadline) {
			t.Fatal("function did not start listening")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// captureOutput runs fn with os.Stdout, os.Stderr and the log package
// redirected, and returns everything written to them.
func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	log.SetOutput(w)
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() {
		os.Stdout, os.Stderr = stdout, stderr
		log.SetOutput(os.Stderr)
	}()
	fn()
	_ = w.Close()
	return <-done
}

// assertAdmitted sends req and checks security's verdict. Admitted means the
// request reached the generated stub, which answers 500 (not implemented);
// refused is a 401 (no valid token) or a 403 (a valid token that is not
// permitted; TestGenerate_BearerForbiddenIs403 tells the two apart). Anything
// else -- a 404 from a routing miss, a 400 -- is neither, so it must not count
// as a pass for either side.
func assertAdmitted(t *testing.T, req *http.Request, admitted bool, format string, args ...any) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", fmt.Sprintf(format, args...), err)
	}
	_ = resp.Body.Close()
	ok := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
	if admitted {
		ok = resp.StatusCode == http.StatusInternalServerError
	}
	if !ok {
		t.Errorf("%s: status %d (admitted=%v)", fmt.Sprintf(format, args...), resp.StatusCode, admitted)
	}
}
`
	require.NoError(t, os.WriteFile("cmd/jwt_probe_helpers_test.go", []byte(helpers), 0644))
}
