package conformance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The runtime environment every function server gets: the values the host
// would set, which the tokens below are minted for.
//
// cmd/testdata/jwt_probe_helpers.go.txt mints the cmd/ probes' tokens for
// the same audience, issuer, basePath and grant (its testBasePath and
// functionGrant): it is compiled inside a generated module, so it cannot
// import these. Change both together.
const (
	audience = "https://fn.example.test"
	issuer   = "https://host.example.test"
	// basePath is the function's FUNCTION_BASEPATH, and grant the function
	// grant host-manager's gate requires for it (kdex-tech/fngogen#34). In
	// a case, the string "$grant" stands for grant and "$basePath" inside a
	// string for basePath.
	basePath = "/v1/probe"
	grant    = "functions:" + basePath + ":read"
)

// piiMarker is in every claim value that carries PII in the tokens the suite
// mints (sub, email, name): the function must never write it to its log.
const piiMarker = "pii-"

// keyring is one server run's signing keys: primary is the key the JWKS
// serves by default (kid "k"), other is a key it never serves, rotated the
// key a rotation brings in, and secret an HMAC key, which a JWKS can carry
// as an oct key but which must verify nothing.
type keyring struct {
	primary, other, rotated *ecdsa.PrivateKey
	secret                  []byte
}

func newKeyring(t *testing.T) *keyring {
	t.Helper()
	return &keyring{primary: newKey(t), other: newKey(t), rotated: newKey(t), secret: []byte("0123456789abcdef0123456789abcdef")}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var b64 = base64.RawURLEncoding.EncodeToString

func ecJWK(kid string, k *ecdsa.PrivateKey, alg bool, extra string) string {
	a := ""
	if alg {
		a = `"alg":"ES256",`
	}
	pub, err := k.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf(`{"kty":"EC","crv":"P-256","kid":%q,%s"use":"sig","x":%q,"y":%q%s}`,
		kid, a, b64(pub[1:33]), b64(pub[33:]), extra)
}

// jwksDocuments are the JWKS documents the suite's host can serve, by the
// name a case gives them (server.jwks, a step's jwks; docs/conformance.md
// lists them, and the case validator refuses any other name): each returns
// the document, or ok false for one that answers 503 as a host that is still
// starting does.
var jwksDocuments = map[string]func(kr *keyring) (doc string, ok bool){
	"primary": func(kr *keyring) (string, bool) { return jwksKeys(ecJWK("k", kr.primary, true, "")), true },
	"rotated": func(kr *keyring) (string, bool) { return jwksKeys(ecJWK("rotated", kr.rotated, true, "")), true },
	"overlap": func(kr *keyring) (string, bool) {
		return jwksKeys(ecJWK("k", kr.primary, true, ""), ecJWK("rotated", kr.rotated, true, "")), true
	},
	// The primary key twice, declaring ES256 and declaring no alg, and the
	// HMAC secret twice as oct keys, declaring HS256 and no alg.
	"hardening": func(kr *keyring) (string, bool) {
		return jwksKeys(ecJWK("es", kr.primary, true, ""), ecJWK("noalg", kr.primary, false, ""),
			fmt.Sprintf(`{"kty":"oct","kid":"hs","alg":"HS256","use":"sig","k":%q}`, b64(kr.secret)),
			fmt.Sprintf(`{"kty":"oct","kid":"hsnoalg","use":"sig","k":%q}`, b64(kr.secret))), true
	},
	"empty":   func(*keyring) (string, bool) { return `{"keys":[]}`, true },
	"no-keys": func(*keyring) (string, bool) { return `{}`, true },
	"oct-only": func(kr *keyring) (string, bool) {
		return jwksKeys(fmt.Sprintf(`{"kty":"oct","kid":"hs","alg":"HS256","k":%q}`, b64(kr.secret))), true
	},
	// Over the 1 MiB a function reads of a JWKS.
	"oversized": func(kr *keyring) (string, bool) {
		return jwksKeys(ecJWK("k", kr.primary, true, fmt.Sprintf(`,"x-pad":%q`, strings.Repeat("a", 1<<20)))), true
	},
	"down": func(*keyring) (string, bool) { return "", false },
}

func jwksKeys(jwks ...string) string { return `{"keys":[` + strings.Join(jwks, ",") + `]}` }

// knownJWKS reports whether a case may name the JWKS: one of jwksDocuments,
// or "" for primary.
func knownJWKS(name string) bool {
	_, ok := jwksDocuments[name]
	return name == "" || ok
}

// jwksDocument returns the named JWKS the suite's host serves (primary for
// ""), or ok false for "down".
func (kr *keyring) jwksDocument(name string) (doc string, ok bool, err error) {
	if name == "" {
		name = "primary"
	}
	build, found := jwksDocuments[name]
	if !found {
		return "", false, fmt.Errorf("unknown JWKS %q", name)
	}
	doc, ok = build(kr)
	return doc, ok, nil
}

// jwksHost is the host's JWKS endpoint, as the suite controls it: which
// document it serves can change between a case's steps, and it counts its
// fetches.
type jwksHost struct {
	*httptest.Server
	kr      *keyring
	mu      sync.Mutex
	current string
	fetches atomic.Int32
}

func startJWKSHost(t *testing.T, kr *keyring, initial string) *jwksHost {
	t.Helper()
	h := &jwksHost{kr: kr}
	h.serve(t, initial)
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.fetches.Add(1)
		h.mu.Lock()
		name := h.current
		h.mu.Unlock()
		doc, ok, _ := kr.jwksDocument(name)
		if !ok {
			http.Error(w, "host starting", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(doc))
	}))
	t.Cleanup(h.Close)
	return h
}

// serve switches the document the host serves.
func (h *jwksHost) serve(t *testing.T, name string) {
	t.Helper()
	if _, _, err := h.kr.jwksDocument(name); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.current = name
	h.mu.Unlock()
}

// Token is a case's recipe for the token it presents. The zero recipe is a
// valid FAT for the suite's host: signed ES256 with the primary key (kid
// "k"), sub, email and name carrying piiMarker, aud, iss, iat now and exp in
// an hour, and no entitlements claim.
type Token struct {
	// Key signs the token: primary (the default), other (a key no JWKS
	// serves), rotated, hmac (the HMAC secret, with alg HS256), none (alg
	// none, no signature) or fresh (a new key per token, kid forged-<n>).
	Key string `json:"key,omitempty"`
	// KID overrides the key's kid.
	KID *string `json:"kid,omitempty"`
	// Claims are set over the defaults. JSON null sets the claim to null.
	// On exp, nbf and iat a string like "+20s", "-1h" is that offset from
	// now. In strings, "$grant" and "$basePath" are expanded (see grant).
	Claims map[string]any `json:"claims,omitempty"`
	// Omit removes default claims.
	Omit []string `json:"omit,omitempty"`
	// Raw is the Authorization header's credential verbatim, instead of a
	// minted token: a token no runtime could parse.
	Raw string `json:"raw,omitempty"`
}

var offset = regexp.MustCompile(`^[+-][0-9]+[smh]$`)

var freshKID atomic.Int32

// mint signs the recipe.
func (tok *Token) mint(t *testing.T, kr *keyring) string {
	t.Helper()
	if tok.Raw != "" {
		return tok.Raw
	}
	now := time.Now()
	claims := map[string]any{
		"sub": piiMarker + "sub-alice", "email": piiMarker + "email@example.test", "name": piiMarker + "name Alice",
		"aud": audience, "iss": issuer, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	for _, k := range tok.Omit {
		delete(claims, k)
	}
	for k, v := range tok.Claims {
		if s, ok := v.(string); ok && offset.MatchString(s) && (k == "exp" || k == "nbf" || k == "iat") {
			d, err := time.ParseDuration(strings.TrimPrefix(s, "+"))
			if err != nil {
				t.Fatal(err)
			}
			v = now.Add(d).Unix()
		}
		claims[k] = expand(v)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}

	alg, kid := "ES256", "k"
	var key *ecdsa.PrivateKey
	switch tok.Key {
	case "", "primary":
		key = kr.primary
	case "other":
		key = kr.other
	case "rotated":
		key, kid = kr.rotated, "rotated"
	case "fresh":
		key, kid = newKey(t), fmt.Sprintf("forged-%d", freshKID.Add(1))
	case "hmac":
		alg, kid = "HS256", "hs"
	case "none":
		alg = "none"
	default:
		t.Fatalf("unknown token key %q", tok.Key)
	}
	if tok.KID != nil {
		kid = *tok.KID
	}
	header, err := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	signing := b64(header) + "." + b64(payload)
	switch alg {
	case "none":
		return signing + "."
	case "HS256":
		mac := hmac.New(sha256.New, kr.secret)
		mac.Write([]byte(signing))
		return signing + "." + b64(mac.Sum(nil))
	}
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// expand replaces "$grant" and "$basePath" in a claim value's strings.
func expand(v any) any {
	switch v := v.(type) {
	case string:
		if v == "$grant" {
			return grant
		}
		return strings.ReplaceAll(v, "$basePath", basePath)
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = expand(e)
		}
		return out
	}
	return v
}
