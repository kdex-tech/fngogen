package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The golden output of the generator: what fngogen writes for every fixture
// of test-fixtures/, pinned as one sha256 per file in
// testdata/golden.sha256. It is the safety net for refactoring the generator
// (kdex-tech/fngogen#33): the generated Go must stay byte-identical. The
// manifest is never edited to make a refactor pass; a change to generated
// output is a behaviour change and needs its own commit saying so.
//
// For each variant the manifest holds:
//   - prepared: the spec after `fngogen --prepare` (the core's rewrite);
//   - <target>/<file>: every file `fngogen` writes into the target directory;
//   - stderr: the warnings fngogen prints, one per line, sorted (they come
//     out in map order);
//   - error: the refusal, quoted, for a fixture generation refuses.
//
// ogen's own output (api/) is not pinned: it is the pinned ogen's, not
// fngogen's, and fngogen's files already depend on every signature in it.

//go:embed testdata/golden.sha256
var goldenManifest string

// goldenVariant is one generation: a fixture, and the flags fngogen runs
// with besides --spec.
type goldenVariant struct {
	name    string
	fixture string
	args    []string
}

// goldenVariants is every fixture with the default flags, plus the
// non-default --target and -api-import.
func goldenVariants(t *testing.T) []goldenVariant {
	t.Helper()
	fixtures, err := filepath.Glob(filepath.Join(fixturesDir, "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, fixtures)
	var variants []goldenVariant
	for _, f := range fixtures {
		base := filepath.Base(f)
		variants = append(variants, goldenVariant{name: strings.TrimSuffix(base, ".json"), fixture: base})
	}
	return append(variants,
		goldenVariant{name: "openapi-spec+target-test", fixture: "openapi-spec.json", args: []string{"--target", "test"}},
		goldenVariant{name: "openapi-spec-sse-bearer+api-import", fixture: "openapi-spec-sse-bearer.json", args: []string{"-api-import", "example.com/svc/head/api"}},
	)
}

// TestGolden_EveryFixture generates every variant and compares the result
// with testdata/golden.sha256. On a mismatch it prints the manifest the
// current code produces, so the difference can be seen file by file.
func TestGolden_EveryFixture(t *testing.T) {
	var got []string
	for _, v := range goldenVariants(t) {
		got = append(got, goldenLines(t, v)...)
	}
	want := strings.Split(strings.TrimSuffix(goldenManifest, "\n"), "\n")
	if !assert.Equal(t, want, got, "generated output differs from testdata/golden.sha256") {
		t.Logf("current manifest:\n%s\n", strings.Join(got, "\n"))
	}
}

// goldenLines generates v in a fresh directory, as entry-point.sh does --
// --prepare, the pinned ogen, then fngogen -- and returns its manifest
// lines: "<variant> <what> <value>".
func goldenLines(t *testing.T, v goldenVariant) []string {
	t.Helper()
	dir := t.TempDir()
	spec, err := os.ReadFile(filepath.Join(fixturesDir, v.fixture))
	require.NoError(t, err)
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("openapi-spec.json", spec, 0644))

	line := func(what, value string) string { return v.name + " " + what + " " + value }
	if err := run([]string{"--prepare", "--spec", "openapi-spec.json"}); err != nil {
		return []string{line("error", strconv.Quote(err.Error()))}
	}
	prepared, err := os.ReadFile("openapi-spec.json")
	require.NoError(t, err)
	lines := []string{line("prepared", goldenSum(prepared))}

	if out, err := inDir(dir, ogenBinary(t), "--target", "api", "--clean", "openapi-spec.json").CombinedOutput(); err != nil {
		t.Fatalf("%s: ogen: %v\n%s", v.name, err, out)
	}
	stderr, runErr := captureStderr(t, func() error {
		return run(append([]string{"--spec", "openapi-spec.json"}, v.args...))
	})
	if runErr != nil {
		return append(lines, line("error", strconv.Quote(runErr.Error())))
	}

	target := "cmd"
	for i, a := range v.args {
		if a == "--target" && i+1 < len(v.args) {
			target = v.args[i+1]
		}
	}
	err = filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines = append(lines, line(filepath.ToSlash(path), goldenSum(b)))
		return nil
	})
	require.NoError(t, err)

	warnings := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if stderr == "" {
		warnings = nil
	}
	slices.Sort(warnings)
	return append(lines, line("stderr", goldenSum([]byte(strings.Join(warnings, "\n")))))
}

func goldenSum(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// captureStderr runs fn with os.Stderr redirected to a file, and returns
// what fn wrote there.
func captureStderr(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	require.NoError(t, err)
	saved := os.Stderr
	os.Stderr = f
	fnErr := fn()
	os.Stderr = saved
	require.NoError(t, f.Close())
	out, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	return string(out), fnErr
}

// TestGolden_ManifestCoversEveryFixture: a fixture added to test-fixtures/
// must get golden lines, or it would generate unpinned.
func TestGolden_ManifestCoversEveryFixture(t *testing.T) {
	for _, v := range goldenVariants(t) {
		assert.Contains(t, "\n"+goldenManifest, "\n"+v.name+" ", fmt.Sprintf("no golden lines for %s", v.name))
	}
}
