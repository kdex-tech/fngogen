package golang

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kdex-tech/fngogen/internal/core"
)

// The unit tests of the Go backend's helpers. The backend's output, driven
// through the fngogen command, is tested in cmd/ (codegen_test.go, the
// security probes and the golden manifest).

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

// TestRender_HandBuiltFunctionIsSecuredByItsRequirements: whether a Function
// is secured follows from its requirement table, so even a Function built
// without core.Build cannot render a route table it does not enforce.
func TestRender_HandBuiltFunctionIsSecuredByItsRequirements(t *testing.T) {
	target := filepath.Join(t.TempDir(), "cmd")
	fn := &core.Function{Requirements: map[string][][]string{"GET /x": {{"x:read"}}}}
	require.NoError(t, Render(&Server{}, fn, Options{Target: target, APIImport: DefaultAPIImport}))
	out, err := os.ReadFile(filepath.Join(target, "main.go"))
	require.NoError(t, err)
	assert.Contains(t, string(out), "NewSecurity()")

	target = filepath.Join(t.TempDir(), "cmd")
	require.NoError(t, Render(&Server{}, &core.Function{}, Options{Target: target, APIImport: DefaultAPIImport}))
	out, err = os.ReadFile(filepath.Join(target, "main.go"))
	require.NoError(t, err)
	assert.NotContains(t, string(out), "NewSecurity()")
}

// TestRender_RefusesNilFunction: Render writes nothing for a nil Function.
func TestRender_RefusesNilFunction(t *testing.T) {
	target := filepath.Join(t.TempDir(), "cmd")
	assert.Error(t, Render(&Server{}, nil, Options{Target: target, APIImport: DefaultAPIImport}))
	assert.NoDirExists(t, target)
}

// TestTemplateSources: every template the backend renders is in the
// templates/go tree.
func TestTemplateSources(t *testing.T) {
	for _, src := range []string{mainTemplate, defaultTemplate, customTemplate, customRawTemplate, customServerTemplate} {
		assert.Contains(t, src, "package main")
	}
}
