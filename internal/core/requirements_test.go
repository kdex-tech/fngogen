package core

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// mustReqs is operationRequirements for a spec that must be well formed.
func mustReqs(t *testing.T, spec map[string]any) map[string][][]string {
	t.Helper()
	table, err := operationRequirements(spec)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func reqSpec(t *testing.T, top, opSec string) map[string]any {
	t.Helper()
	s := `{"paths":{"/v1/x/{id}":{"put":{` + opSec + `}}}`
	if top != "" {
		s += `,"security":` + top
	}
	return mustDoc(t, s+`}`)
}

// TestPlaceholderRoutes: only a route one of whose requirement strings can
// hold a {placeholder} needs its request bound; every other route's
// requirements bind to themselves. A "{" anywhere counts, so the set is a
// superset of the routes the entitlements library would bind.
func TestPlaceholderRoutes(t *testing.T) {
	got := placeholderRoutes(map[string][][]string{
		"GET /a":     {{"stores:{id}:read"}},
		"GET /b":     {{"x"}, {"tenants:{tid}/stores::read"}},
		"GET /c":     {{"stores:s1:read"}, {"y"}},
		"GET /d":     {{}},
		"PUT /e/{x}": {{"stores::write"}},
	})
	want := []string{"GET /a", "GET /b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("placeholderRoutes = %v, want %v", got, want)
	}
	if got := placeholderRoutes(nil); len(got) != 0 {
		t.Errorf("placeholderRoutes(nil) = %v, want none", got)
	}
}

func TestOperationRequirements_KeepsAlternativesSeparate(t *testing.T) {
	got := mustReqs(t, reqSpec(t, "", `"security":[{"bearer":["a"]},{"bearer":["b","c"]}]`))
	want := map[string][][]string{"PUT /v1/x/{id}": {{"a"}, {"b", "c"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOperationRequirements_UnionsSchemes(t *testing.T) {
	got := mustReqs(t, reqSpec(t, "", `"security":[{"oauth2":["a"],"bearer":["b","a"]}]`))
	want := map[string][][]string{"PUT /v1/x/{id}": {{"b", "a"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOperationRequirements_OptionalAuth(t *testing.T) {
	got := mustReqs(t, reqSpec(t, "", `"security":[{},{"bearer":["a"]}]`))
	want := map[string][][]string{"PUT /v1/x/{id}": {{"a"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := mustReqs(t, reqSpec(t, "", `"security":[{}]`)); len(got) != 0 {
		t.Fatalf("only {} must have no entry, got %v", got)
	}
}

func TestOperationRequirements_TopLevelInheritance(t *testing.T) {
	doc := mustDoc(t, `{"security":[{"bearer":["t"]}],"paths":{
		"/a":{"get":{}},
		"/b":{"get":{"security":[]}}}}`)
	got := mustReqs(t, doc)
	want := map[string][][]string{"GET /a": {{"t"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOperationRequirements_AuthenticatedOnly(t *testing.T) {
	got := mustReqs(t, reqSpec(t, "", `"security":[{"bearer":[]}]`))
	want := map[string][][]string{"PUT /v1/x/{id}": {{}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if alt := got["PUT /v1/x/{id}"][0]; alt == nil {
		t.Fatal("alternative must be a non-nil empty slice")
	}
}

func TestOperationRequirements_PreparedEqualsUnprepared(t *testing.T) {
	raw, err := os.ReadFile("../../test-fixtures/openapi-spec-oauth2.json")
	if err != nil {
		t.Fatal(err)
	}
	prepared, _, err := PrepareSpec(raw)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(prepared, &b); err != nil {
		t.Fatal(err)
	}
	before, after := mustReqs(t, a), mustReqs(t, b)
	if len(before) == 0 {
		t.Fatal("fixture should declare requirements")
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("unprepared %v != prepared %v", before, after)
	}
}

// TestOperationRequirements_NullSecurityInherits: ogen reads an operation's
// `security: null` as absent, so the operation inherits the top-level
// security; the table must agree, or the function admits what ogen guards.
func TestOperationRequirements_NullSecurityInherits(t *testing.T) {
	got := mustReqs(t, reqSpec(t, `[{"bearer":["t"]}]`, `"security":null`))
	want := map[string][][]string{"PUT /v1/x/{id}": {{"t"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestOperationRequirements_RejectsMalformed: a requirement the table cannot
// read must fail generation, never shrink to "any valid token" or vanish.
func TestOperationRequirements_RejectsMalformed(t *testing.T) {
	for _, tc := range []struct{ top, op string }{
		{"", `"security":[{"oauth2":"users:write"}]`},
		{"", `"security":[{"oauth2":[123]}]`},
		{"", `"security":["bearer"]`},
		{"", `"security":{"bearer":[]}`},
		{`[{"oauth2":"users:write"}]`, ``},
	} {
		if got, err := operationRequirements(reqSpec(t, tc.top, tc.op)); err == nil {
			t.Errorf("top %s op %s: no error, table %v", tc.top, tc.op, got)
		}
	}
}

// TestOperationRequirements_Conformance is the case list shared with
// kdex-fnnodejsgen (src/parse.test.ts): both generators must
// turn each declared security into the same alternatives. Where they differ by
// design, fnnodejsgen keeps {} as a last alternative and this table drops it:
// here ogen admits the empty alternative on its own. An alternative holding an
// apiKey scheme is dropped (the key only tells the proxy to accept API keys),
// and bearer and oauth2 strings are both checked against the FAT's
// entitlements. See kdex-tech/fngogen#25.
func TestOperationRequirements_Conformance(t *testing.T) {
	for _, tc := range []struct {
		security string
		want     [][]string // nil: no entry, the operation has no security
	}{
		{`[{"oauth2":["b","a"],"bearer":["a","c"]}]`, [][]string{{"a", "c", "b"}}},
		{`[{"bearer":["a"]},{"bearer":["b","c"]}]`, [][]string{{"a"}, {"b", "c"}}},
		{`[{},{"oauth2":["x"]}]`, [][]string{{"x"}}},
		{`[{"oauth2":["x"]}]`, [][]string{{"x"}}},
		{`[{"bearer":[]}]`, [][]string{{}}},
		{`[{"bearer":["x"]},{"apiKeyHeader":["x"]},{"apiKeyQuery":["x"]}]`, [][]string{{"x"}}},
		{`[{"apiKeyCookie":[]},{"bearer":["x"]}]`, [][]string{{"x"}}},
		{`[{},{"apiKeyHeader":[]}]`, nil},
		{`[]`, nil},
	} {
		got := mustReqs(t, reqSpec(t, "", `"security":`+tc.security))
		alts, present := got["PUT /v1/x/{id}"]
		if tc.want == nil {
			if present {
				t.Errorf("%s: got %v, want no entry", tc.security, alts)
			}
			continue
		}
		if !reflect.DeepEqual(alts, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.security, alts, tc.want)
		}
	}
	// {} admits with no token: the operation's security includes it, so ogen
	// lets the call through when the bearer handler skips.
	if got := mustReqs(t, reqSpec(t, "", `"security":[{}]`)); len(got) != 0 {
		t.Errorf("[{}]: got %v, want no entry", got)
	}
}

// TestOperationRequirements_SchemeRules is kdex-tech/fngogen#25: the table
// refuses what --prepare refuses, with the same text, so a spec generated
// without --prepare cannot slip an oidc or apiKey-only requirement through.
func TestOperationRequirements_SchemeRules(t *testing.T) {
	for _, tc := range schemeRuleRejections {
		t.Run(tc.name, func(t *testing.T) {
			got, err := operationRequirements(reqSpec(t, tc.top, tc.op))
			if err == nil {
				t.Fatalf("no error, table %v", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, want it to contain %q", err, w)
				}
			}
		})
	}
}

// TestOperationRequirements_RejectsUnseenPathShapes: a path item whose
// operations the table cannot see -- a $ref, or OpenAPI 3.2's query and
// additionalOperations -- is a generation error naming the shape, not a
// silently missing entry.
func TestOperationRequirements_RejectsUnseenPathShapes(t *testing.T) {
	for shape, item := range unseenPathShapes {
		_, err := operationRequirements(mustDoc(t, `{"paths":{"/x":`+item+`}}`))
		if err == nil || !strings.Contains(err.Error(), shape) || !strings.Contains(err.Error(), "/x") {
			t.Errorf("%s: err = %v, want an error naming %q and /x", shape, err, shape)
		}
	}
}
