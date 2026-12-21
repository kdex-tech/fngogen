package conformance

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The suite's own machinery: a check that cannot fail would let every
// backend pass.

func TestLogProblems(t *testing.T) {
	tok := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJwaWktc3ViLWFsaWNlIn0.c2lnbmF0dXJlc2lnbmF0dXJl"
	assert.Empty(t, logProblems("JWKS from http://127.0.0.1 loaded\n", []string{tok}))
	assert.Len(t, logProblems("security: claims sub=pii-sub-alice\n", nil), 1, "a claim value")
	assert.Len(t, logProblems("token "+tok+"\n", []string{tok}), 3, "the token, its claims segment, and the marker base64-encoded in it")
	assert.Len(t, logProblems("claims eyJzdWIiOiJwaWktc3ViLWFsaWNlIn0\n", []string{tok}), 2, "the claims segment alone, and the marker in it")
	assert.Empty(t, logProblems("short x.y.z\n", []string{"x.y.z"}), "segments too short to be a token's are not matched")

	// The marker in the forms a claim value can be logged in.
	assert.Len(t, logProblems(`claims {"sub":"pii\u002dsub-alice"}`+"\n", nil), 1, "JSON-escaped hyphen")
	assert.Len(t, logProblems(`claims \u0070\u0069\u0069\u002D`+"\n", nil), 1, "JSON-escaped throughout, upper-case hex")
	for pad := range 3 {
		for name, enc := range map[string]*base64.Encoding{
			"url": base64.RawURLEncoding, "std": base64.StdEncoding,
		} {
			line := "claim " + enc.EncodeToString([]byte(strings.Repeat("x", pad)+piiMarker+"sub-alice")) + "\n"
			assert.Len(t, logProblems(line, nil), 1, "base64 %s at alignment %d: %s", name, pad, line)
		}
	}
	assert.Len(t, logProblems("claims "+b64([]byte(`{"sub":"pii-sub-alice"}`))+"\n", nil), 1, "a base64url claims object")
}

// TestStartProcessRetriesATakenPort: a server whose port another listener
// took after it was picked is not reported ready on a dial that reaches
// that listener; it is started again on another port.
func TestStartProcessRetriesATakenPort(t *testing.T) {
	taken, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	defer func() { _ = taken.Close() }()
	takenPort := taken.Addr().(*net.TCPAddr).Port

	pick := freePort
	picks := 0
	freePort = func() (int, error) {
		picks++
		if picks == 1 {
			return takenPort, nil
		}
		return pick()
	}
	t.Cleanup(func() { freePort = pick })

	srv, err := startProcess(t, func() *exec.Cmd { return exec.Command(os.Args[0]) }, []string{helperEnv + "=listen"})
	require.NoError(t, err)
	assert.Equal(t, 2, picks, "a second port after the taken one")
	assert.NotEqual(t, fmt.Sprintf("http://127.0.0.1:%d", takenPort), srv.BaseURL)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(srv.BaseURL)
	require.NoError(t, err, "a dial that reached the taken port's listener, which never answers")
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, "helper", string(body), "the dial reaches the started server")
}

func TestCheckContract(t *testing.T) {
	answer := func(code int, headers map[string]string) *http.Response {
		resp := &http.Response{StatusCode: code, Header: http.Header{}}
		for k, v := range headers {
			resp.Header.Set(k, v)
		}
		return resp
	}
	assert.Empty(t, checkContract(answer(401, nil), []byte(`{"error_message":"unauthorized"}`)))
	assert.Empty(t, checkContract(answer(403, nil), []byte(` {"error_message": "forbidden"}`)), "compared as JSON")
	assert.NotEmpty(t, checkContract(answer(401, nil), []byte(`{"error_message":"invalid token: token is expired"}`)))
	assert.NotEmpty(t, checkContract(answer(403, nil), []byte(`{"error_message":"unauthorized"}`)))
	assert.Empty(t, checkContract(answer(503, map[string]string{"Retry-After": "2"}), nil))
	assert.NotEmpty(t, checkContract(answer(503, nil), nil), "no Retry-After")
	assert.NotEmpty(t, checkContract(answer(503, map[string]string{"Retry-After": "60"}), nil), "beyond the 30s backoff cap")
	assert.Empty(t, checkContract(answer(204, map[string]string{"X-Conformance-Handler": "ran"}), nil))
	assert.NotEmpty(t, checkContract(answer(200, nil), nil), "a 2xx the stub did not answer")
}

func TestCaseProblem(t *testing.T) {
	ok := Case{ID: "x", Pins: "y", Step: Step{Request: Request{Method: "GET", Path: "/"}, Expect: Expect{Status: 200}}}
	assert.Empty(t, ok.problem())
	for name, mutate := range map[string]func(*Case){
		"no id":                 func(c *Case) { c.ID = "" },
		"slash in id":           func(c *Case) { c.ID = "a/b" },
		"no pins":               func(c *Case) { c.Pins = "" },
		"languages without why": func(c *Case) { c.Languages = []string{"go"} },
		"steps and request":     func(c *Case) { c.Steps = []Step{c.Step} },
		"jwks switch at top":    func(c *Case) { c.JWKS = "rotated" },
		"no status":             func(c *Case) { c.Expect.Status = 0 },
		"bad within":            func(c *Case) { c.Within = "soon" },
		"unknown server jwks":   func(c *Case) { c.Server.JWKS = "primray" },
		"unknown step jwks": func(c *Case) {
			c.Steps = []Step{c.Step, {JWKS: "rotate"}}
			c.Step = Step{}
		},
		"negative fetch bound": func(c *Case) { c.JWKSFetchesAtLeast = new(int32(-1)) },
		"fetch bounds crossed": func(c *Case) {
			c.JWKSFetchesAtLeast, c.JWKSFetchesAtMost = new(int32(2)), new(int32(1))
		},
		"fetch bound on a jwks switch": func(c *Case) {
			c.Steps = []Step{c.Step, {JWKS: "rotated", JWKSFetchesAtLeast: new(int32(1))}}
			c.Step = Step{}
		},
	} {
		c := ok
		mutate(&c)
		assert.NotEmpty(t, c.problem(), name)
	}
}

// TestTokenMint: a minted token carries the recipe's claims over the
// defaults, and its ES256 signature verifies with the key's public half.
func TestTokenMint(t *testing.T) {
	kr := newKeyring(t)
	kid := "noalg"
	tok := (&Token{KID: &kid, Omit: []string{"email"}, Claims: map[string]any{
		"entitlements": []any{"a", "$grant", "functions:$basePath:all"}, "exp": "-20s", "sub": nil,
	}}).mint(t, kr)
	parts := strings.Split(tok, ".")
	require.Len(t, parts, 3)

	var header map[string]string
	decodeSegment(t, parts[0], &header)
	assert.Equal(t, map[string]string{"alg": "ES256", "kid": "noalg", "typ": "JWT"}, header)

	var claims map[string]any
	decodeSegment(t, parts[1], &claims)
	assert.Equal(t, []any{"a", grant, "functions:" + basePath + ":all"}, claims["entitlements"])
	assert.NotContains(t, claims, "email")
	assert.Contains(t, claims, "sub")
	assert.Nil(t, claims["sub"], "null sets the claim to null")
	assert.Less(t, claims["exp"].(float64), claims["iat"].(float64))
	assert.Equal(t, audience, claims["aud"])

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.Len(t, sig, 64)
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	assert.True(t, ecdsa.Verify(&kr.primary.PublicKey, digest[:], r, s))

	assert.True(t, strings.HasSuffix((&Token{Key: "none"}).mint(t, kr), "."), "alg none has no signature")
	assert.Equal(t, "raw", (&Token{Raw: "raw"}).mint(t, kr))
}

func decodeSegment(t *testing.T, segment string, v any) {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(segment)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, v))
}
