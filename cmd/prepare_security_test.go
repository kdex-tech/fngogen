package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const canonicalSchemes = `{"bearer":{"type":"http","scheme":"bearer","bearerFormat":"JWT"}}`

func mustDoc(t *testing.T, s string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestBearerOnlySecurity(t *testing.T) {
	op := func(sec string) string {
		return `{"paths":{"/x":{"put":{"security":` + sec + `}}}}`
	}
	tests := []struct {
		name string
		in   string
		want string // expected put security
	}{
		{"merged and deduped in sorted scheme order",
			op(`[{"oauth2":["b","a"],"bearer":["a","c"]}]`), `[{"bearer":["a","c","b"]}]`},
		{"alternatives stay separate",
			op(`[{"bearer":["a"]},{"bearer":["b","c"]}]`), `[{"bearer":["a"]},{"bearer":["b","c"]}]`},
		{"oauth2 strings kept as bearer strings",
			op(`[{"oauth2":["x"]}]`), `[{"bearer":["x"]}]`},
		{"empty alternative stays empty",
			op(`[{},{"oauth2":["x"]}]`), `[{},{"bearer":["x"]}]`},
		{"bearer without strings",
			op(`[{"bearer":[]}]`), `[{"bearer":[]}]`},
		{"apiKey alternatives dropped: the knowdb shape",
			op(`[{"bearer":["x"]},{"apiKeyHeader":["x"]},{"apiKeyQuery":["x"]}]`), `[{"bearer":["x"]}]`},
		{"scopeless apiKey alternative dropped, not widened to any FAT",
			op(`[{"apiKeyCookie":[]},{"bearer":["x"]}]`), `[{"bearer":["x"]}]`},
		{"apiKey beside {} leaves {}",
			op(`[{},{"apiKeyHeader":[]},{"oauth2":["y"]}]`), `[{},{"bearer":["y"]}]`},
		{"schemes reduced to canonical",
			`{"components":{"securitySchemes":{"jwt":{"type":"http","scheme":"bearer"},"apiKeyHeader":{"type":"apiKey","in":"header","name":"X"}}},"paths":{"/x":{"put":{"security":[{"oauth2":["a"]},{"apiKeyHeader":["a"]}]}}}}`,
			`[{"bearer":["a"]}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := mustDoc(t, tt.in)
			if changed, err := bearerOnlySecurity(doc); err != nil || !changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			got := doc["paths"].(map[string]any)["/x"].(map[string]any)["put"].(map[string]any)["security"]
			if !reflect.DeepEqual(got, mustDoc(t, `{"s":`+tt.want+`}`)["s"]) {
				t.Errorf("security = %v, want %s", got, tt.want)
			}
			schemes := doc["components"].(map[string]any)["securitySchemes"]
			if !reflect.DeepEqual(schemes, mustDoc(t, canonicalSchemes)) {
				t.Errorf("securitySchemes = %v", schemes)
			}
		})
	}
}

func TestBearerOnlySecurity_TopLevelAndOperations(t *testing.T) {
	doc := mustDoc(t, `{"security":[{"oauth2":["a"]}],"paths":{
		"/x":{"parameters":[{"name":"p"}],"x-kdex-metadata":{"k":1},
			"get":{"security":[]},"put":{}}}}`)
	if changed, err := bearerOnlySecurity(doc); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if !reflect.DeepEqual(doc["security"], mustDoc(t, `{"s":[{"bearer":["a"]}]}`)["s"]) {
		t.Errorf("top-level security = %v", doc["security"])
	}
	item := doc["paths"].(map[string]any)["/x"].(map[string]any)
	if !reflect.DeepEqual(item["get"].(map[string]any)["security"], []any{}) {
		t.Errorf("get security = %v", item["get"])
	}
	if _, has := item["put"].(map[string]any)["security"]; has {
		t.Error("put gained a security key")
	}
	if !reflect.DeepEqual(item["parameters"], []any{map[string]any{"name": "p"}}) ||
		!reflect.DeepEqual(item["x-kdex-metadata"], map[string]any{"k": float64(1)}) {
		t.Errorf("path item extras changed: %v", item)
	}
}

func TestBearerOnlySecurity_NoSecurityUntouched(t *testing.T) {
	in := `{"paths":{"/x":{"get":{"responses":{}}}}}`
	doc := mustDoc(t, in)
	if changed, err := bearerOnlySecurity(doc); err != nil || changed {
		t.Errorf("changed=%v err=%v for a spec with no security", changed, err)
	}
	if !reflect.DeepEqual(doc, mustDoc(t, in)) {
		t.Error("doc was mutated")
	}
}

func TestBearerOnlySecurity_AlreadyCanonical(t *testing.T) {
	doc := mustDoc(t, `{"components":{"securitySchemes":`+canonicalSchemes+`},
		"paths":{"/x":{"get":{"security":[{"bearer":["a"]},{}]}}}}`)
	if changed, err := bearerOnlySecurity(doc); err != nil || changed {
		t.Errorf("changed=%v err=%v for a canonical spec", changed, err)
	}
}

func TestUnionAlternative(t *testing.T) {
	if got := (alternative{"a": []string{}}).union(); got == nil || len(got) != 0 {
		t.Errorf("got %#v, want empty non-nil", got)
	}
	if got := (alternative{"oauth2": {"b", "a"}, "bearer": {"a", "c"}}).union(); !reflect.DeepEqual(got, []string{"a", "c", "b"}) {
		t.Errorf("got %v, want [a c b]: sorted scheme order, first occurrence kept", got)
	}
}

func TestPrepareSpec_BearerOnlyCanonicalIsUnchanged(t *testing.T) {
	spec := []byte(`{"components":{"securitySchemes":` + canonicalSchemes + `},"paths":{"/x":{"get":{"security":[{"bearer":["a"]}]}}}}`)
	out, changed, err := prepareSpec(spec)
	if err != nil || changed || string(out) != string(spec) {
		t.Errorf("changed=%v err=%v out=%s", changed, err, out)
	}
}

func TestPrepareSpec_RewritesSecurity(t *testing.T) {
	spec := []byte(`{"paths":{"/x":{"get":{"security":[{"oauth2":["a"]}]}}}}`)
	out, changed, err := prepareSpec(spec)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	doc := mustDoc(t, string(out))
	if _, ok := doc["components"].(map[string]any)["securitySchemes"].(map[string]any)["bearer"]; !ok {
		t.Errorf("no bearer scheme: %s", out)
	}
}

// TestBearerOnlySecurity_RejectsMalformed: a security value ogen would reject
// must fail preparation. Read leniently, `{"oauth2": "users:write"}` became
// {"bearer": []}, which any valid token satisfies (fail open).
func TestBearerOnlySecurity_RejectsMalformed(t *testing.T) {
	for name, sec := range map[string]string{
		"scheme value not an array": `[{"oauth2":"users:write"}]`,
		"non-string scope":          `[{"oauth2":[123]}]`,
		"null scheme value":         `[{"oauth2":null}]`,
		"alternative not an object": `["bearer"]`,
		"security not an array":     `{"bearer":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			for where, doc := range map[string]string{
				"operation": `{"paths":{"/x":{"put":{"security":` + sec + `}}}}`,
				"top-level": `{"security":` + sec + `,"paths":{"/x":{"put":{}}}}`,
			} {
				if _, err := bearerOnlySecurity(mustDoc(t, doc)); err == nil {
					t.Errorf("%s: no error for %s", where, sec)
				}
			}
		})
	}
}

func TestPrepareSpec_RejectsMalformedSecurity(t *testing.T) {
	_, _, err := prepareSpec([]byte(`{"paths":{"/x":{"get":{"security":[{"oauth2":"users:write"}]}}}}`))
	if err == nil || !strings.Contains(err.Error(), "GET /x") {
		t.Errorf("err = %v, want an error naming GET /x", err)
	}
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

// unseenPathShapes are path items whose operations the security rewrite and
// the requirement table cannot see, keyed by the shape the error must name.
var unseenPathShapes = map[string]string{
	"$ref":                 `{"$ref":"#/components/pathItems/X"}`,
	"query":                `{"query":{"security":[{"oauth2":["a"]}]}}`,
	"additionalOperations": `{"additionalOperations":{"PURGE":{"security":[{"oauth2":["a"]}]}}}`,
}

// TestPrepareSpec_RejectsUnseenPathShapes: a path item the rewrite cannot see
// into would keep its declared schemes; generation must fail naming the shape.
func TestPrepareSpec_RejectsUnseenPathShapes(t *testing.T) {
	for shape, item := range unseenPathShapes {
		_, _, err := prepareSpec([]byte(`{"paths":{"/x":` + item + `}}`))
		if err == nil || !strings.Contains(err.Error(), shape) || !strings.Contains(err.Error(), "/x") {
			t.Errorf("%s: err = %v, want an error naming %q and /x", shape, err, shape)
		}
	}
}

// schemeRuleRejections are the security declarations generation refuses, the
// same three rules nexus-manager's KDexFunction admission applies, with the
// text each error must carry. top is the top-level security ("" for none); op
// is the security member of PUT /v1/x/{id} ("" for none). See
// kdex-tech/fngogen#25.
var schemeRuleRejections = []struct {
	name, top, op string
	want          []string
}{
	{"oidc", "", `"security":[{"oidc":["x"]}]`,
		[]string{`PUT /v1/x/{id} security[0]: scheme "oidc" is not supported: a function only receives FATs; use bearer or oauth2`}},
	{"openIdConnect beside bearer", "", `"security":[{"bearer":["a"]},{"openIdConnect":["x"]}]`,
		[]string{`PUT /v1/x/{id} security[1]: scheme "openIdConnect" is not supported`}},
	{"oidc on an optional-auth operation", "", `"security":[{},{"oidc":[]}]`,
		[]string{`PUT /v1/x/{id} security[1]: scheme "oidc" is not supported`}},
	{"oidc beside an apiKey", "", `"security":[{"bearer":["a"]},{"apiKeyHeader":[],"oidc":[]}]`,
		[]string{`PUT /v1/x/{id} security[1]: scheme "oidc" is not supported`}},
	{"oidc at the top level, inherited by nothing", `[{"oidc":["x"]}]`, `"security":[]`,
		[]string{`top-level security[0]: scheme "oidc" is not supported`}},
	{"apiKey only", "", `"security":[{"apiKeyHeader":[]}]`,
		[]string{`PUT /v1/x/{id}: every security alternative requires an apiKey scheme, which nothing can satisfy at the gate; add a bearer or oauth2 alternative (an apiKey scheme only marks that the function also accepts API keys)`}},
	{"apiKey only, two alternatives", "", `"security":[{"apiKeyHeader":["x"]},{"apiKeyQuery":["x"]}]`,
		[]string{`PUT /v1/x/{id}: every security alternative requires an apiKey scheme`}},
	{"apiKey only, inherited from the top level", `[{"apiKeyCookie":[]}]`, "",
		[]string{`PUT /v1/x/{id}: every security alternative requires an apiKey scheme`}},
	{"apiKey mixed with bearer", "", `"security":[{"apiKeyHeader":[],"bearer":["x"]}]`,
		[]string{`PUT /v1/x/{id} security[0]: alternative mixes apiKeyHeader with bearer, which can never be satisfied at the gate; use separate alternatives, e.g. [{bearer: [...]}, {apiKeyHeader: [...]}]`}},
	{"apiKey mixed with oauth2", "", `"security":[{"bearer":["x"]},{"oauth2":["x"],"apiKeyQuery":["x"]}]`,
		[]string{`PUT /v1/x/{id} security[1]: alternative mixes apiKeyQuery with oauth2`, "use separate alternatives"}},
	{"apiKey mixed at the top level, inherited by nothing", `[{"apiKeyHeader":[],"bearer":[]}]`, `"security":[]`,
		[]string{`top-level security[0]: alternative mixes apiKeyHeader with bearer`}},
	{"unknown scheme name", "", `"security":[{"Bearer":["a"]}]`,
		[]string{`PUT /v1/x/{id} security[0]: scheme "Bearer" is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery`}},
	{"scopeless typo'd apiKey beside bearer", "", `"security":[{"bearer":["x"]},{"apikeyHeader":[]}]`,
		[]string{`PUT /v1/x/{id} security[1]: scheme "apikeyHeader" is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery`}},
	{"unknown scheme name beside bearer in one alternative", "", `"security":[{"bearer":["x"],"mutualTLS":[]}]`,
		[]string{`PUT /v1/x/{id} security[0]: scheme "mutualTLS" is not supported; use bearer`}},
	{"unknown scheme name on an optional-auth operation", "", `"security":[{},{"basic":[]}]`,
		[]string{`PUT /v1/x/{id} security[1]: scheme "basic" is not supported; use bearer`}},
	{"unknown scheme name at the top level, inherited by nothing", `[{"jwt":["x"]}]`, `"security":[]`,
		[]string{`top-level security[0]: scheme "jwt" is not supported; use bearer`}},
}

// TestPrepareSpec_SchemeRules is kdex-tech/fngogen#25: --prepare refuses an
// oidc scheme, an operation only API keys could satisfy, and an alternative
// mixing an API key with bearer or oauth2, naming where. Defence in depth:
// admission refuses the same specs first.
func TestPrepareSpec_SchemeRules(t *testing.T) {
	for _, tc := range schemeRuleRejections {
		t.Run(tc.name, func(t *testing.T) {
			spec := `{"paths":{"/v1/x/{id}":{"put":{` + tc.op + `}}}`
			if tc.top != "" {
				spec += `,"security":` + tc.top
			}
			_, _, err := prepareSpec([]byte(spec + `}`))
			if err == nil {
				t.Fatalf("no error for top %s op %s", tc.top, tc.op)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, want it to contain %q", err, w)
				}
			}
		})
	}
}

// TestSchemeRules_CheckOrder pins the order the rules are checked in, which
// nexus-manager's admission (checkOperationSecurity) follows too, so a spec
// breaking several rules gets the same first error from both: the whole
// array's shape; then, alternative by alternative, its scheme values in
// sorted name order, its names in sorted order (oidc or unknown refused),
// and the mixed check; last, the every-alternative-apiKey check. Each want is
// the whole error. See kdex-tech/fngogen#25.
func TestSchemeRules_CheckOrder(t *testing.T) {
	const loc = `security of PUT /v1/x/{id}`
	for _, tc := range []struct{ name, op, want string }{
		{"array shape before any alternative's names", `[{"Bearer":[]},null]`,
			loc + `: alternative 1: want an object, got <nil>`},
		{"values before names, within an alternative", `[{"oidc":[],"zzz":"x"}]`,
			loc + `: security scheme "zzz": want an array of strings, got string`},
		{"one alternative at a time: names of 0 before values of 1", `[{"zzz":[]},{"bearer":"x"}]`,
			`PUT /v1/x/{id} security[0]: scheme "zzz" is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery`},
		{"one alternative at a time: mixed 0 before unknown 1", `[{"apiKeyHeader":[],"bearer":[]},{"zzz":[]}]`,
			`PUT /v1/x/{id} security[0]: alternative mixes apiKeyHeader with bearer, which can never be satisfied at the gate; use separate alternatives, e.g. [{bearer: [...]}, {apiKeyHeader: [...]}]`},
		{"names in sorted order: oidc before zzz", `[{"zzz":[],"oidc":[]}]`,
			`PUT /v1/x/{id} security[0]: scheme "oidc" is not supported: a function only receives FATs; use bearer or oauth2`},
		{"names in sorted order: Bearer before oidc", `[{"oidc":[],"Bearer":[]}]`,
			`PUT /v1/x/{id} security[0]: scheme "Bearer" is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery`},
		{"names before mixed", `[{"apiKeyHeader":[],"bearer":[],"oidc":[]}]`,
			`PUT /v1/x/{id} security[0]: scheme "oidc" is not supported: a function only receives FATs; use bearer or oauth2`},
		{"mixed before every-alternative-apiKey", `[{"apiKeyHeader":[]},{"apiKeyQuery":[],"oauth2":[]}]`,
			`PUT /v1/x/{id} security[1]: alternative mixes apiKeyQuery with oauth2, which can never be satisfied at the gate; use separate alternatives, e.g. [{oauth2: [...]}, {apiKeyQuery: [...]}]`},
		{"unknown before every-alternative-apiKey", `[{"apiKeyHeader":[]},{"zzz":[]}]`,
			`PUT /v1/x/{id} security[1]: scheme "zzz" is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery`},
		{"every-alternative-apiKey last", `[{"apiKeyHeader":[]},{"apiKeyQuery":["x"]}]`,
			`PUT /v1/x/{id}: every security alternative requires an apiKey scheme, which nothing can satisfy at the gate; add a bearer or oauth2 alternative (an apiKey scheme only marks that the function also accepts API keys)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := `{"paths":{"/v1/x/{id}":{"put":{"security":` + tc.op + `}}}}`
			if _, _, err := prepareSpec([]byte(spec)); err == nil || err.Error() != tc.want {
				t.Errorf("--prepare: err = %v\nwant %s", err, tc.want)
			}
			if _, err := operationRequirements(mustDoc(t, spec)); err == nil || err.Error() != tc.want {
				t.Errorf("requirement table: err = %v\nwant %s", err, tc.want)
			}
		})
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
