package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entry-point.sh, the codegen Job's script, driven against real modules.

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

// TestEntryPoint_FailsForVersionedReplaceBelowFloor: a replace that names a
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
	spec["info"].(map[string]any)["description"] = `first line\nsecond line, "quoted", \t tab`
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

func moduleVersion(t *testing.T, root, module string) string {
	t.Helper()
	out, err := inDir(root, "go", "list", "-m", "-f", "{{.Version}}", module).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func entitlementsVersion(t *testing.T, root string) string {
	t.Helper()
	return moduleVersion(t, root, entitlementsModule)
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
