package core

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The core's PrepareSpec is language-neutral: it rewrites security and runs
// the steps a backend hands it. The Go backend's step (ogen's SSE marking) is
// tested in internal/backend/golang.

// TestPrepareSpec_LeavesEventStreamsToTheBackend: without a backend step, a
// spec that declares server-sent events (and needs no security rewrite) is
// returned byte-for-byte: the core injects no ogen extension.
func TestPrepareSpec_LeavesEventStreamsToTheBackend(t *testing.T) {
	spec := []byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},
	"paths":{"/v1/events":{"get":{"operationId":"streamEvents",
	"responses":{"200":{"description":"ok","content":{"text/event-stream":{"schema":{"type":"string"}}}}}}}}}`)
	out, changed, err := PrepareSpec(spec)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, spec, out)
}

// TestPrepareSpec_RunsStepsAfterSecurity: a backend step sees the rewritten
// security, and its change alone re-encodes the spec.
func TestPrepareSpec_RunsStepsAfterSecurity(t *testing.T) {
	var sawBearer bool
	step := func(doc map[string]any) bool {
		components, _ := doc["components"].(map[string]any)
		schemes, _ := components["securitySchemes"].(map[string]any)
		_, sawBearer = schemes["bearer"]
		doc["x-step"] = true
		return true
	}
	out, changed, err := PrepareSpec([]byte(`{"paths":{"/x":{"get":{"security":[{"oauth2":["a"]}]}}}}`), step)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.True(t, sawBearer, "the step must run after the security rewrite")
	assert.Contains(t, string(out), `"x-step":true`)

	spec := []byte(`{"paths":{"/x":{"get":{}}}}`)
	out, changed, err = PrepareSpec(spec, func(map[string]any) bool { return false })
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, spec, out)
}

// A spec that needs no rewrite is returned byte-for-byte, so the prepare
// step is invisible to every function that declares only the bearer scheme.
func TestPrepareSpec_NoRewriteIsUnchanged(t *testing.T) {
	spec, err := os.ReadFile("../../test-fixtures/openapi-spec.json")
	require.NoError(t, err)
	out, changed, err := PrepareSpec(spec)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, spec, out)
}

// TestPrepareSpec_KeepsLargeNumbersExact: a rewrite re-encodes the spec, and a
// number decoded as float64 comes back rounded: int64's maximum becomes
// 9223372036854776000, which ogen rejects as out of range, and an enum value
// silently changes. Every number must survive byte-exact.
func TestPrepareSpec_KeepsLargeNumbersExact(t *testing.T) {
	spec, err := os.ReadFile("../../test-fixtures/openapi-spec-large-numbers.json")
	require.NoError(t, err)
	out, changed, err := PrepareSpec(spec)
	require.NoError(t, err)
	require.True(t, changed, "the oauth2 security must be rewritten, so the spec is re-encoded")
	for _, n := range []string{"9223372036854775807", "-9223372036854775808", "12345678901234567"} {
		assert.Contains(t, string(out), n)
	}
}
