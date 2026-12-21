package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The --prepare flag: run() hands the spec to the core's PrepareSpecFile
// with the Go backend's step. What the preparation does is tested in
// internal/core and internal/backend/golang.

func TestRun_PrepareRewritesSpecInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openapi-spec.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"paths":{"/v1/events":{"get":{
	"responses":{"200":{"description":"ok","content":{"text/event-stream":{"schema":{"type":"string"}}}}}}}}}`), 0644))

	require.NoError(t, run([]string{"--prepare", "--spec", path}))

	out, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"x-ogen-raw-response":true`)
}

// TestRun_RefusesOIDCFixture: run --prepare fails on the openIdConnect
// fixture, naming the scheme, and leaves the spec file untouched. The
// refusal rules themselves (malformed requirements included) are tested in
// internal/core.
func TestRun_RefusesOIDCFixture(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join(fixturesDir, "openapi-spec-openIdConnect.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "openapi-spec.json")
	if err := os.WriteFile(path, spec, 0644); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"--prepare", "--spec", path})
	if err == nil || !strings.Contains(err.Error(), `GET /v1/users/{id} security[0]: scheme "openIdConnect" is not supported`) {
		t.Errorf("err = %v, want the openIdConnect refusal", err)
	}
	if out, _ := os.ReadFile(path); string(out) != string(spec) {
		t.Errorf("spec rewritten: %s", out)
	}
}
