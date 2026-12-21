package conformance

import (
	"bytes"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"text/template"

	"github.com/kdex-tech/fngogen/internal/backend/golang"
)

// goDriver is the Go backend's driver: the generation entry-point.sh runs
// (fngogen --prepare, the pinned ogen, fngogen), with the stub below in
// place of the author's handler, built into one binary per fixture.
type goDriver struct {
	once        sync.Once
	err         error
	toolsDir    string
	fngogen     string
	ogen        string
	ogenVersion string
}

func (d *goDriver) Language() string { return "go" }

// tools builds, once per run, the fngogen binary from this checkout and the
// ogen it pins (the tool in go.mod), as the image installs them.
func (d *goDriver) tools(t *testing.T) {
	t.Helper()
	d.once.Do(func() {
		// The test binary imports internal/ and templates/, but not cmd/
		// or the ogen pin: reading them lets go test's cache see a change
		// to the generator it builds below.
		inputs, _ := filepath.Glob(filepath.Join(repoRoot, "cmd", "*.go"))
		for _, f := range append(inputs, filepath.Join(repoRoot, "go.mod"), filepath.Join(repoRoot, "go.sum")) {
			if _, d.err = os.ReadFile(f); d.err != nil {
				return
			}
		}
		d.toolsDir, d.err = os.MkdirTemp("", "fngogen-conformance-")
		if d.err != nil {
			return
		}
		toolsDirs = append(toolsDirs, d.toolsDir)
		d.fngogen = filepath.Join(d.toolsDir, "fngogen")
		d.ogen = filepath.Join(d.toolsDir, "ogen")
		for _, args := range [][]string{
			{"build", "-o", d.fngogen, "./cmd"},
			{"build", "-o", d.ogen, "github.com/ogen-go/ogen/cmd/ogen"},
		} {
			c := exec.Command("go", args...)
			c.Dir = repoRoot
			if out, err := c.CombinedOutput(); err != nil {
				d.err = &toolError{args: args, err: err, out: out}
				return
			}
		}
		out, err := exec.Command(d.fngogen, "--ogen-version").Output()
		if err != nil {
			d.err = err
			return
		}
		d.ogenVersion = strings.TrimSpace(string(out))
	})
	if d.err != nil {
		t.Fatal(d.err)
	}
}

func (d *goDriver) Generate(t *testing.T, specPath string) string {
	t.Helper()
	d.tools(t)
	dir := t.TempDir()
	spec, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	run(t, dir, "go", "mod", "init", "function")
	if err := os.WriteFile(filepath.Join(dir, "openapi-spec.json"), spec, 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, dir, d.fngogen, "--prepare", "--spec", "openapi-spec.json")
	run(t, dir, d.ogen, "--target", "api", "--clean", "openapi-spec.json")
	run(t, dir, d.fngogen, "--spec", "openapi-spec.json")
	writeGoStub(t, dir)
	run(t, dir, "go", "get", "github.com/ogen-go/ogen@"+d.ogenVersion)
	run(t, dir, "go", "mod", "tidy")
	run(t, dir, "go", "build", "-o", "function-server", "./cmd")
	return dir
}

func (d *goDriver) Start(t *testing.T, dir string, env []string) (*Server, error) {
	t.Helper()
	return startProcess(t, func() *exec.Cmd { return exec.Command(filepath.Join(dir, "function-server")) }, env)
}

// writeGoStub replaces the author's files of a generated Go function --
// custom.go's NewHandler and custom_server.go's ServerConfig -- with the
// suite's stub (see Driver): every operation whose ogen result is a pointer,
// or an error alone, answers its response's zero value; any other result (a
// value or a sum type, which no conformance fixture declares) falls back to
// default.go's not-implemented stub.
func writeGoStub(t *testing.T, dir string) {
	t.Helper()
	srv, err := golang.ReadServer(filepath.Join(dir, "api", "oas_server_gen.go"))
	if err != nil {
		t.Fatal(err)
	}
	mainSrc, err := os.ReadFile(filepath.Join(dir, "cmd", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	data := goStubData{Secured: strings.Contains(string(mainSrc), "VerifiedTokenContextKey")}
	for _, imp := range srv.StubImports {
		if imp.Path != "net/http" {
			data.Imports = append(data.Imports, imp)
		}
	}
	for _, m := range srv.Methods {
		sm := goStubMethod{Name: m.Name, FullParams: m.FullParams, ParamNames: m.ParamNames, Returns: m.Returns, ReturnsError: m.ReturnsError}
		sm.Ctx, _, _ = strings.Cut(m.ParamNames, ",")
		if !m.ReturnsError && m.Value == "" && strings.HasPrefix(m.ResultType, "*") {
			sm.New = strings.TrimPrefix(m.ResultType, "*")
		}
		data.Methods = append(data.Methods, sm)
	}
	var b bytes.Buffer
	if err := goStubTemplate.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	stub, err := format.Source(b.Bytes())
	if err != nil {
		t.Fatalf("format the stub: %v\n%s", err, b.String())
	}
	custom := "package main\n\nimport \"function/api\"\n\nfunc NewHandler() api.Handler { return conformanceHandler{dh: &defaultHandler{}} }\n"
	if data.Secured {
		custom += "\nfunc ServerOptions() []api.ServerOption { return nil }\n"
	}
	server := "package main\n\nimport \"net/http\"\n\nfunc ServerConfig(srv *http.Server) { srv.Handler = conformanceWrap(srv.Handler) }\n"
	for name, src := range map[string][]byte{
		"conformance_stub.go": stub,
		"custom.go":           []byte(custom),
		"custom_server.go":    []byte(server),
	} {
		if err := os.WriteFile(filepath.Join(dir, "cmd", name), src, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

type goStubData struct {
	Secured bool
	Imports []golang.StubImport
	Methods []goStubMethod
}

type goStubMethod struct {
	Name, FullParams, ParamNames, Returns, Ctx, New string
	ReturnsError                                    bool
}

var goStubTemplate = template.Must(template.New("stub").Parse(`package main

import (
	"context"
	"net/http"
	"strconv"

	"function/api"
	{{range .Imports}}
	{{if .Name}}{{.Name}} {{end}}"{{.Path}}"
	{{- end}}
)

// conformanceHandler is the conformance suite's stub implementation.
type conformanceHandler struct{ dh *defaultHandler }

var _ api.Handler = conformanceHandler{}
{{range .Methods}}
func (h conformanceHandler) {{.Name}}({{.FullParams}}) {{.Returns}} {
	{{- if .ReturnsError}}
	conformanceRan({{.Ctx}})
	return nil
	{{- else if .New}}
	conformanceRan({{.Ctx}})
	return new({{.New}}), nil
	{{- else}}
	return h.dh.{{.Name}}({{.ParamNames}})
	{{- end}}
}
{{end}}
// conformanceReport is what one request's stub learnt about the caller.
type conformanceReport struct {
	ran, entitled, verified bool
	sub                     string
}

type conformanceReportKey struct{}

type subjectClaims interface{ GetSubject() (string, error) }

func conformanceRan(ctx context.Context) {
	r, ok := ctx.Value(conformanceReportKey{}).(*conformanceReport)
	if !ok {
		return
	}
	r.ran = true
	{{- if .Secured}}
	_, r.entitled = ctx.Value(UserContextKey).(subjectClaims)
	if c, ok := ctx.Value(VerifiedTokenContextKey).(subjectClaims); ok {
		r.verified = true
		r.sub, _ = c.GetSubject()
	}
	{{- end}}
}

// conformanceWrap gives every request a report, and writes it as
// X-Conformance-* headers when the stub ran.
func conformanceWrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := &conformanceReport{}
		ctx := context.WithValue(r.Context(), conformanceReportKey{}, rep)
		next.ServeHTTP(&conformanceWriter{ResponseWriter: w, report: rep}, r.WithContext(ctx))
	})
}

type conformanceWriter struct {
	http.ResponseWriter
	report *conformanceReport
	wrote  bool
}

func (w *conformanceWriter) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		if w.report.ran {
			h := w.Header()
			h.Set("X-Conformance-Handler", "ran")
			{{- if .Secured}}
			h.Set("X-Conformance-Entitled", strconv.FormatBool(w.report.entitled))
			h.Set("X-Conformance-Verified", strconv.FormatBool(w.report.verified))
			h.Set("X-Conformance-Sub", w.report.sub)
			{{- end}}
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *conformanceWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

var _ = strconv.FormatBool
`))

type toolError struct {
	args []string
	err  error
	out  []byte
}

func (e *toolError) Error() string {
	return "go " + strings.Join(e.args, " ") + ": " + e.err.Error() + "\n" + string(e.out)
}
