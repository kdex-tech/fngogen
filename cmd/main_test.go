package main

import (
	"embed"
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

// The test harness shared by the generator's tests, and the unit tests of
// main.go. The tests that generate a function and probe it are split by
// concern: codegen_test.go, security_probe_test.go, entrypoint_test.go and
// docker_test.go.

// TestMain removes the ogen binary ogenBinary built, so the run leaves no
// state behind.
func TestMain(m *testing.M) {
	code := m.Run()
	if ogenBin != "" {
		_ = os.RemoveAll(filepath.Dir(ogenBin))
	}
	os.Exit(code)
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

func inDir(dir, name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.Dir = dir
	return c
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	require.NoError(t, err)
	return abs
}

// probeSources are the Go sources the probes write into a generated
// function: testdata/<name>_probe.go.txt for a probe, and the helpers they
// share. They are .go.txt, so the go tool ignores them here.
//
//go:embed testdata/*.go.txt
var probeSources embed.FS

// probeSource returns testdata/<file>.go.txt.
func probeSource(t *testing.T, file string) string {
	t.Helper()
	src, err := probeSources.ReadFile("testdata/" + file + ".go.txt")
	require.NoError(t, err)
	return string(src)
}

// writeProbeSource writes testdata/<file>.go.txt into the generated
// function's cmd package as cmd/<file>_test.go.
func writeProbeSource(t *testing.T, file string) {
	t.Helper()
	require.NoError(t, os.WriteFile("cmd/"+file+"_test.go", []byte(probeSource(t, file)), 0644))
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

// runProbeFile is runProbe for testdata/<name>_probe.go.txt.
func runProbeFile(t *testing.T, name string) {
	t.Helper()
	runProbe(t, name, probeSource(t, name+"_probe"))
}

// writeJWTProbeHelpers writes, into the generated function's cmd package, the
// test JWKS and token minting that the security probes share
// (testdata/jwt_probe_helpers.go.txt): startTestJWKS serves a fresh ES256 key
// and points the generated NewSecurity() at it, and mintTestJWT signs a token
// for that key whose sub, aud, iss and iat are valid, so a rejection is
// attributable to the claims a probe adds. startFunction runs the generated
// main() on a free port, and assertAdmitted sends a request to it and checks
// whether security let it through.
func writeJWTProbeHelpers(t *testing.T) {
	t.Helper()
	writeProbeSource(t, "jwt_probe_helpers")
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

// TestProbeSources: every probe source in testdata declares exactly one test,
// so runProbe can anchor -run on it.
func TestProbeSources(t *testing.T) {
	entries, err := probeSources.ReadDir("testdata")
	require.NoError(t, err)
	var probes int
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_probe.go.txt") {
			continue
		}
		probes++
		src := probeSource(t, strings.TrimSuffix(e.Name(), ".go.txt"))
		assert.Len(t, probeTestName.FindAllStringSubmatch(src, -1), 1, e.Name())
	}
	assert.NotZero(t, probes)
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

func Test_newErrorType(t *testing.T) {
	got, err := newErrorType([]MethodData{{Name: "GetItem", Returns: "(*api.Item, error)"}, {Name: "NewError", Returns: "*api.FailureStatusCode"}})
	require.NoError(t, err)
	assert.Equal(t, "api.FailureStatusCode", got)

	got, err = newErrorType([]MethodData{{Name: "GetItem", Returns: "(*api.Item, error)"}})
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, returns := range []string{"*api.Failure", "api.FailureStatusCode", "*api.FailureStatusCodeWithHeaders"} {
		_, err = newErrorType([]MethodData{{Name: "NewError", Returns: returns}})
		assert.ErrorContains(t, err, "NewError returns "+returns, returns)
	}
}

func TestRun_RejectsInvalidAPIImport(t *testing.T) {
	err := run([]string{"--spec", "openapi-spec.json", "-api-import", "example.com/svc/oas"})
	assert.ErrorContains(t, err, "api-import")
}
