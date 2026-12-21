package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The --prepare flag: run() hands the spec to the core's PrepareSpecFile.
// What the preparation does is tested in internal/core.

// sseSpec is a minimal spec with one SSE operation whose text/event-stream
// media type is the given JSON object.
func sseSpec(media string) []byte {
	return []byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},
	"paths":{"/v1/events":{"get":{"operationId":"streamEvents",
	"responses":{"200":{"description":"ok","content":{"text/event-stream":` + media + `}}}}}}}`)
}

// rawResponseAt decodes spec and returns the x-ogen-raw-response value at the
// given media type of GET /v1/events' 200 response (nil when absent).
func rawResponseAt(t *testing.T, spec []byte, mediaType string) any {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(spec, &doc))
	media := doc["paths"].(map[string]any)["/v1/events"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)[mediaType].(map[string]any)
	return media["x-ogen-raw-response"]
}

func TestRun_PrepareRewritesSpecInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openapi-spec.json")
	require.NoError(t, os.WriteFile(path, sseSpec(`{"schema":{"type":"string"}}`), 0644))

	require.NoError(t, run([]string{"--prepare", "--spec", path}))

	out, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, true, rawResponseAt(t, out, "text/event-stream"))
}

func TestRun_RejectsMalformedSecurity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openapi-spec.json")
	spec := []byte(`{"paths":{"/x":{"get":{"security":[{"oauth2":[123]}]}}}}`)
	if err := os.WriteFile(path, spec, 0644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--prepare", "--spec", path}); err == nil {
		t.Error("run --prepare accepted a malformed security requirement")
	}
	if out, _ := os.ReadFile(path); string(out) != string(spec) {
		t.Errorf("spec rewritten: %s", out)
	}
}

// TestRun_RefusesOIDCFixture: run --prepare fails on the openIdConnect
// fixture, naming the scheme, and leaves the spec as it was.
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
