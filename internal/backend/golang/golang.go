// Package golang is the Go language backend: it renders a core.Function as a
// Go function server over the api package ogen generated from the prepared
// spec. ReadServer reads ogen's Handler and RawHandler signatures, and Render
// writes main.go and default.go (regenerated on every run) and the author's
// custom.go, custom_server.go and custom_raw.go (written once) from the
// templates in templates/go. Only Go concerns live here: the authorization
// decisions come from core. See kdex-tech/fngogen#33.
package golang

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/Masterminds/sprig/v3"

	"github.com/kdex-tech/fngogen/internal/core"
	"github.com/kdex-tech/fngogen/templates"
)

const targetPkg = "api" // The package prefix you want to add

// MethodData holds the info we need for the template
type MethodData struct {
	Name       string
	FullParams string // e.g., "ctx context.Context, req api.OptUser"
	ParamNames string // e.g., "ctx, req"
	Returns    string // e.g., "(*api.User, error)"
	// ReturnsError is true when the method returns only an error (a
	// content-less OpenAPI response, which ogen renders as `Foo(ctx) error`).
	// The stub return statement is two-valued for `(T, error)` but must be
	// single-valued here, or the generated code won't compile (issue #3).
	ReturnsError bool
	// ResultType is T for a `(T, error)` method. The stub returns T's zero
	// value: ogen renders some results as struct values (e.g. a single
	// binary response), for which `return nil, ...` does not compile
	// (issue #10).
	ResultType string
	// Value is the stub's return expression for a method whose one result is
	// not an error: ogen's NewError for a shared default response, which
	// returns *<Schema>StatusCode (issue #31).
	Value string
	// packages are the local names of the packages the signature names,
	// other than the api package.
	packages []string
}

// TemplateData is what the templates render: the core.Function's decisions
// and the ogen signatures, in the shape the Go templates read.
type TemplateData struct {
	// APIImport is the import path of the ogen-generated api package
	// (-api-import; function/api by default). See kdex-tech/fngogen#11.
	APIImport string
	// EntitlementBindings is every operation's x-entitlement-binding,
	// keyed "METHOD /path": core.Function.Bindings. See
	// kdex-tech/fngogen#15.
	EntitlementBindings map[string]map[string][]core.BindingSource
	Methods             []MethodData
	// NewErrorType is T when the spec is secured and ogen's Handler has
	// NewError(ctx, err) *T -- convenient errors, for a default response
	// every operation shares -- and "" otherwise. ogen then answers
	// security errors through NewError, so main.go wraps the author's
	// handler in securityErrorsFirst. See kdex-tech/fngogen#21.
	NewErrorType string
	// OperationRequirements is every operation's security alternatives,
	// keyed "METHOD /path", which the generated HandleBearer authorizes
	// from: core.Function.Requirements. See kdex-tech/fngogen#18.
	OperationRequirements map[string][][]string
	// PlaceholderRoutes are the routes of OperationRequirements whose
	// requests bindRequestPlaceholders binds:
	// core.Function.PlaceholderRoutes.
	PlaceholderRoutes []string
	// Raw is true when ogen generated a RawHandler: operations whose
	// response is marked x-ogen-raw-response (every text/event-stream
	// response, see MarkEventStreams) are served by it with the
	// http.ResponseWriter. See kdex-tech/fngogen#9.
	Raw        bool
	RawMethods []MethodData
	// Security is true when some operation declares a non-empty security
	// alternative (core.Function.Secured()): exactly when ogen's NewServer
	// takes a SecurityHandler. The presence of components.securitySchemes
	// is not the test, because a prepared spec whose operations declare
	// only {} keeps the schemes it had.
	Security bool
	// StubImports are the packages default.go's stubs need beyond context,
	// fmt and the api package: those the Handler and RawHandler signatures
	// name (jx.Raw for a free-form schema, time.Time, uuid.UUID,
	// http.ResponseWriter, ...), and net/http for a NewError stub. See
	// kdex-tech/fngogen#31.
	StubImports []StubImport
}

// StubImport is one import of default.go: Name is set only when the ogen file
// imports Path under an explicit name.
type StubImport struct {
	Name string
	Path string
}

var (
	mainTemplate         = templateSource("main")
	defaultTemplate      = templateSource("default")
	customTemplate       = templateSource("custom")
	customRawTemplate    = templateSource("custom_raw")
	customServerTemplate = templateSource("custom_server")
)

// templateSource returns templates/go/<name>.go.tmpl.
func templateSource(name string) string {
	src, err := templates.Go.ReadFile("go/" + name + ".go.tmpl")
	if err != nil {
		panic(err)
	}
	return string(src)
}

// Server is what the backend reads from ogen's generated server file: the
// methods of its Handler and RawHandler interfaces, and the imports their
// stubs need.
type Server struct {
	Methods     []MethodData
	RawMethods  []MethodData
	StubImports []StubImport
}

// ReadServer reads ogen's generated server file (api/oas_server_gen.go).
func ReadServer(path string) (*Server, error) {
	fset := token.NewFileSet()
	node, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	methods := interfaceMethods(fset, node, "Handler")
	rawMethods := interfaceMethods(fset, node, "RawHandler")
	return &Server{
		Methods:     methods,
		RawMethods:  rawMethods,
		StubImports: signatureImports(node, append(append([]MethodData{}, methods...), rawMethods...)),
	}, nil
}

// Options are the Go backend's flags.
type Options struct {
	// Target is the directory the files are written into (--target).
	Target string
	// APIImport is the import path of ogen's api package (-api-import),
	// checked by ValidateAPIImport.
	APIImport string
}

// Render writes fn's Go server for srv into opts.Target, creating it when
// missing: main.go and default.go every time, custom.go and
// custom_server.go when absent, and custom_raw.go when absent and ogen
// generated a RawHandler. A secured function whose hand-written files call
// WithErrorHandler, or whose ogen NewError cannot answer security errors, is
// an error (see refuseAuthorErrorHandler and newErrorType). fn must come
// from core.Build; a nil fn is an error and nothing is written.
func Render(srv *Server, fn *core.Function, opts Options) error {
	if fn == nil {
		return errors.New("no function model to render")
	}
	templateData := TemplateData{
		APIImport:             opts.APIImport,
		EntitlementBindings:   fn.Bindings,
		Methods:               srv.Methods,
		OperationRequirements: fn.Requirements,
		PlaceholderRoutes:     fn.PlaceholderRoutes,
		Raw:                   len(srv.RawMethods) > 0,
		RawMethods:            srv.RawMethods,
		Security:              fn.Secured(),
		StubImports:           srv.StubImports,
	}

	if _, err := os.Stat(opts.Target); err != nil {
		if err := os.MkdirAll(opts.Target, 0755); err != nil {
			return err
		}
	}
	if templateData.Security {
		if err := refuseAuthorErrorHandler(opts.Target); err != nil {
			return err
		}
		var err error
		if templateData.NewErrorType, err = newErrorType(srv.Methods); err != nil {
			return err
		}
	}

	if err := generateSourceFile(mainTemplate, templateData, opts.Target, "main.go", true); err != nil {
		return err
	}
	if err := generateSourceFile(defaultTemplate, templateData, opts.Target, "default.go", true); err != nil {
		return err
	}
	if err := generateSourceFile(customTemplate, templateData, opts.Target, "custom.go", false); err != nil {
		return err
	}
	// ServerConfig, like NewRawHandler below, lives in its own
	// never-overwritten file rather than in custom.go, so functions
	// scaffolded before it existed still get it. See kdex-tech/fngogen#12.
	if err := generateSourceFile(customServerTemplate, templateData, opts.Target, "custom_server.go", false); err != nil {
		return err
	}
	// NewRawHandler lives in its own never-overwritten file rather than in
	// custom.go, so a function that gains its first event-stream operation
	// after custom.go was scaffolded still gets the constructor.
	if templateData.Raw {
		if err := generateSourceFile(customRawTemplate, templateData, opts.Target, "custom_raw.go", false); err != nil {
			return err
		}
	}

	return nil
}

// interfaceMethods returns the methods of the named interface type in the
// ogen-generated server file (Handler, or RawHandler), or nil when the file
// declares no such interface.
func interfaceMethods(fset *token.FileSet, node *ast.File, name string) []MethodData {
	var methods []MethodData
	ast.Inspect(node, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != name {
			return true
		}
		inter, ok := ts.Type.(*ast.InterfaceType)
		if !ok {
			return true
		}

		for _, method := range inter.Methods.List {
			fType, ok := method.Type.(*ast.FuncType)
			if !ok {
				continue
			}

			// Before prefixType rewrites the field types in place: every
			// selector there is a package the ogen file imports.
			packages := selectorPackages(fType)
			fullParams, names := parseParams(fset, fType.Params)
			results := fieldTypes(fset, fType.Results)
			md := MethodData{
				Name:         method.Names[0].Name,
				FullParams:   fullParams,
				ParamNames:   strings.Join(names, ", "),
				Returns:      stringifyFields(fset, fType.Results),
				ReturnsError: len(results) == 1 && results[0] == "error",
				packages:     packages,
			}
			switch len(results) {
			case 1:
				if !md.ReturnsError {
					md.Value = valueStub(results[0])
				}
			case 2:
				md.ResultType = results[0]
			}
			methods = append(methods, md)
		}
		return false
	})
	return methods
}

// valueStub is the return expression of a stub whose one result, of type
// typ, is not an error. That is ogen's NewError for a shared default
// response: a *<Schema>StatusCode gets status 500, so an operation the author
// hasn't implemented still answers 500 through it; any other pointer gets a
// new zero value, and any other type its zero value.
func valueStub(typ string) string {
	switch {
	case strings.HasPrefix(typ, "*") && strings.HasSuffix(typ, "StatusCode"):
		return "&" + typ[1:] + "{StatusCode: http.StatusInternalServerError}"
	case strings.HasPrefix(typ, "*"):
		return "new(" + typ[1:] + ")"
	default:
		return "*new(" + typ + ")"
	}
}

// newErrorType returns T when methods, ogen's Handler, has NewError(ctx, err)
// *T, and "" when it has no NewError. T must be a <Schema>StatusCode, which
// securityErrorsFirst answers a security error with: any other NewError
// result is an error, rather than a function whose security errors would
// reach the author's NewError. See kdex-tech/fngogen#21.
func newErrorType(methods []MethodData) (string, error) {
	for _, m := range methods {
		if m.Name != "NewError" {
			continue
		}
		if !strings.HasPrefix(m.Returns, "*"+targetPkg+".") || !strings.HasSuffix(m.Returns, "StatusCode") {
			return "", fmt.Errorf("ogen's Handler.NewError returns %s, not a pointer to a <Schema>StatusCode: the generated security error handling cannot answer through it", m.Returns)
		}
		return strings.TrimPrefix(m.Returns, "*"), nil
	}
	return "", nil
}

// selectorPackages returns the local names of the packages a method signature
// names through qualified identifiers, such as jx in jx.Raw.
func selectorPackages(fType *ast.FuncType) []string {
	var names []string
	ast.Inspect(fType, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				names = append(names, id.Name)
			}
			return false
		}
		return true
	})
	return names
}

// signatureImports returns the imports default.go needs for the stubs of
// methods: each package their signatures name that the ogen file imports,
// except context (always imported), and net/http for a NewError stub. They
// are sorted by path, without duplicates.
func signatureImports(node *ast.File, methods []MethodData) []StubImport {
	byName := map[string]StubImport{}
	for _, spec := range node.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		imp := StubImport{Path: path}
		name := importName(path)
		if spec.Name != nil {
			imp.Name, name = spec.Name.Name, spec.Name.Name
		}
		byName[name] = imp
	}
	needed := map[string]StubImport{}
	for _, m := range methods {
		for _, name := range m.packages {
			if imp, ok := byName[name]; ok && imp.Path != "context" {
				needed[imp.Path] = imp
			}
		}
		if strings.Contains(m.Value, "http.") {
			needed["net/http"] = StubImport{Path: "net/http"}
		}
	}
	imports := make([]StubImport, 0, len(needed))
	for _, imp := range needed {
		imports = append(imports, imp)
	}
	sort.Slice(imports, func(i, j int) bool { return imports[i].Path < imports[j].Path })
	return imports
}

// importName is the package name an import path declares by convention: its
// last element, without a /vN major-version suffix or a .vN suffix.
func importName(path string) string {
	parts := strings.Split(path, "/")
	name := parts[len(parts)-1]
	if len(parts) > 1 && len(name) > 1 && name[0] == 'v' && strings.Trim(name[1:], "0123456789") == "" {
		name = parts[len(parts)-2]
	}
	if i := strings.Index(name, ".v"); i > 0 {
		name = name[:i]
	}
	return name
}

func generateSourceFile(templateString string, templateData TemplateData, outputDir string, outputFileName string, overwrite bool) error {
	tmpl := template.Must(template.New("impl").Funcs(sprig.TxtFuncMap()).Parse(templateString))
	var implBuf bytes.Buffer
	if err := tmpl.Execute(&implBuf, templateData); err != nil {
		return err
	}

	formattedOut, err := format.Source(implBuf.Bytes())
	if err != nil {
		_ = os.WriteFile(filepath.Join(outputDir, "debug-"+outputFileName), implBuf.Bytes(), 0644)
		return err
	}

	if !overwrite {
		if _, err := os.Stat(filepath.Join(outputDir, outputFileName)); err == nil {
			return nil
		}
	}

	return os.WriteFile(filepath.Join(outputDir, outputFileName), formattedOut, 0644)
}

func prefixType(expr ast.Expr, prefix string) ast.Expr {
	switch t := expr.(type) {
	case *ast.Ident:
		// Basic types like 'string', 'int', 'error', 'context' should NOT be prefixed
		// You can add more to this list as needed
		builtins := map[string]bool{"string": true, "int": true, "error": true, "bool": true, "context": true}
		if builtins[t.Name] {
			return t
		}
		// Return a SelectorExpr: prefix.Name
		return &ast.SelectorExpr{
			X:   ast.NewIdent(prefix),
			Sel: t,
		}
	case *ast.StarExpr:
		// Handle pointers recursively: *User -> *api.User
		t.X = prefixType(t.X, prefix)
		return t
	case *ast.ArrayType:
		// Handle slices: []User -> []api.User
		t.Elt = prefixType(t.Elt, prefix)
		return t
	case *ast.SelectorExpr:
		// Type is already prefixed (e.g., context.Context), leave it alone
		return t
	default:
		return expr
	}
}

func parseParams(fset *token.FileSet, list *ast.FieldList) (string, []string) {
	if list == nil {
		return "", nil
	}
	var full []string
	var names []string

	for i, field := range list.List {
		prefixedType := prefixType(field.Type, targetPkg)

		var typeBuf bytes.Buffer
		_ = printer.Fprint(&typeBuf, fset, prefixedType)
		typeStr := strings.ReplaceAll(strings.ReplaceAll(typeBuf.String(), "\n", ""), "\t", "")

		if len(field.Names) > 0 {
			for _, n := range field.Names {
				names = append(names, n.Name)
				full = append(full, fmt.Sprintf("%s %s", n.Name, typeStr))
			}
		} else {
			argName := fmt.Sprintf("arg%d", i)
			names = append(names, argName)
			full = append(full, fmt.Sprintf("%s %s", argName, typeStr))
		}
	}
	return strings.Join(full, ", "), names
}

func stringifyFields(fset *token.FileSet, list *ast.FieldList) string {
	parts := fieldTypes(fset, list)
	if len(parts) > 1 {
		return "(" + strings.Join(parts, ", ") + ")"
	}
	return strings.Join(parts, ", ")
}

// fieldTypes renders each field's type, prefixed into the api package.
func fieldTypes(fset *token.FileSet, list *ast.FieldList) []string {
	if list == nil {
		return nil
	}
	var parts []string
	for _, f := range list.List {
		prefixedType := prefixType(f.Type, targetPkg)

		var b bytes.Buffer
		_ = printer.Fprint(&b, fset, prefixedType)
		bString := strings.ReplaceAll(strings.ReplaceAll(b.String(), "\n", ""), "\t", "")
		parts = append(parts, bString)
	}
	return parts
}
