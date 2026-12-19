package main

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// bearerSchemeName is the one security scheme a prepared spec keeps: the
// host-minted JWT (FAT) presented as a bearer token.
const bearerSchemeName = "bearer"

// oauth2SchemeName is checked at the function exactly like bearer: its strings
// against the FAT's entitlements. At the proxy only API-key (PAT-bridge)
// callers can satisfy it.
const oauth2SchemeName = "oauth2"

// apiKeySchemeNames are the schemes that only mark, for the proxy, that the
// function accepts API keys (which turns its PASETO bridge on). Nothing fills
// their slot at the gate, so the function drops every alternative holding one.
var apiKeySchemeNames = []string{"apiKeyCookie", "apiKeyHeader", "apiKeyQuery"}

// oidcSchemeNames are refused at admission and at generation: no caller of a
// function ever presents an OpenID Connect token.
var oidcSchemeNames = []string{"oidc", "openIdConnect"}

// functionAlternatives applies the scheme model to sec, the security
// alternatives found at where ("top-level security" or "security of METHOD
// /path"), and returns those the function checks, in declaration order: {}
// stays, an alternative holding an apiKey scheme is dropped, a bearer or
// oauth2 one is kept. It refuses, naming the location and the alternative's
// index, an oidc (or openIdConnect) scheme, any scheme name other than
// bearer, oauth2 and the three apiKey ones (the gate fills no other slot, so
// reading one as bearer would admit what the gate refuses), and an
// alternative that mixes an apiKey scheme with bearer or oauth2. For an
// operation's effective security (operation true) it also refuses a
// non-empty sec left with no alternative, which nothing could satisfy.
// nexus-manager's KDexFunction admission applies the same rules; after the
// location ("METHOD /path" or "top-level" here,
// "spec.api.paths[/path].method" there) the messages are word for word the
// same. This is defence in depth. A malformed scheme value is an error even
// in an alternative that is dropped. See kdex-tech/fngogen#25.
func functionAlternatives(sec []any, where string, operation bool) ([]map[string]any, error) {
	loc := strings.TrimSuffix(strings.TrimPrefix(where, "security of "), " security")
	kept := []map[string]any{}
	for i, a := range sec {
		alt := a.(map[string]any)
		if _, err := unionAlternative(alt); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		names := slices.Sorted(maps.Keys(alt))
		var apiKey, checked string
		for _, name := range names {
			switch {
			case slices.Contains(oidcSchemeNames, name):
				return nil, fmt.Errorf("%s security[%d]: scheme %q is not supported: a function only receives FATs; use bearer or oauth2", loc, i, name)
			case slices.Contains(apiKeySchemeNames, name):
				if apiKey == "" {
					apiKey = name
				}
			case name == bearerSchemeName || name == oauth2SchemeName:
				if checked == "" {
					checked = name
				}
			default:
				return nil, fmt.Errorf("%s security[%d]: scheme %q is not supported; use bearer, oauth2, apiKeyCookie, apiKeyHeader or apiKeyQuery", loc, i, name)
			}
		}
		if apiKey != "" && checked != "" {
			return nil, fmt.Errorf("%s security[%d]: alternative mixes %s with %s, which can never be satisfied at the gate; use separate alternatives, e.g. [{%s: [...]}, {%s: [...]}]", loc, i, apiKey, checked, checked, apiKey)
		}
		if apiKey == "" {
			kept = append(kept, alt)
		}
	}
	if operation && len(sec) > 0 && len(kept) == 0 {
		return nil, fmt.Errorf("%s: every security alternative requires an apiKey scheme, which nothing can satisfy at the gate; add a bearer or oauth2 alternative (an apiKey scheme only marks that the function also accepts API keys)", loc)
	}
	return kept, nil
}

// checkSecurity applies functionAlternatives to the top-level security and to
// every operation's effective security, so an error names the operation an
// unsatisfiable inherited requirement would guard. It returns the top-level
// alternatives.
func checkSecurity(doc map[string]any) ([]any, error) {
	top, _, err := securityOf(doc, "top-level security")
	if err != nil {
		return nil, err
	}
	if _, err := functionAlternatives(top, "top-level security", false); err != nil {
		return nil, err
	}
	err = eachOperation(doc, func(key string, op map[string]any) error {
		sec, err := effectiveSecurity(top, op, key)
		if err != nil {
			return err
		}
		_, err = functionAlternatives(sec, "security of "+key, true)
		return err
	})
	return top, err
}

// bearerOnlySecurity rewrites every security alternative of the spec (the
// top-level one and each operation's) to what the function checks, under the
// one bearer scheme, so a generated function accepts only the host-minted JWT
// whatever scheme the author declared (see functionAlternatives, whose
// refusals it returns before changing anything). A kept non-empty alternative
// becomes {"bearer": <union of its schemes' strings>}; an empty alternative
// ({}) stays empty; an alternative holding an apiKey scheme is dropped; an
// operation without a security key (or with security: null) is left to
// inherit, and security: [] stays an explicit opt-out. When any scheme is
// still referenced, components.securitySchemes becomes exactly the canonical
// bearer scheme. It reports whether doc changed; a spec already in canonical
// form, or with no security at all, reports false. A malformed security value
// is an error (see securityOf), as is a path item it cannot see into (see
// eachOperation).
func bearerOnlySecurity(doc map[string]any) (bool, error) {
	if _, err := checkSecurity(doc); err != nil {
		return false, err
	}
	changed := false
	used := false
	rewrite := func(holder map[string]any, where string) error {
		sec, present, err := securityOf(holder, where)
		if err != nil || !present {
			return err
		}
		kept, err := functionAlternatives(sec, where, false)
		if err != nil {
			return err
		}
		out := make([]any, len(kept))
		for i, alt := range kept {
			if len(alt) == 0 {
				out[i] = alt
				continue
			}
			used = true
			scopes, err := unionAlternative(alt)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			list := make([]any, len(scopes))
			for j, s := range scopes {
				list[j] = s
			}
			out[i] = map[string]any{bearerSchemeName: list}
		}
		if !reflect.DeepEqual(sec, out) {
			holder["security"] = out
			changed = true
		}
		return nil
	}

	if err := rewrite(doc, "top-level security"); err != nil {
		return false, err
	}
	if err := eachOperation(doc, func(key string, op map[string]any) error {
		return rewrite(op, "security of "+key)
	}); err != nil {
		return false, err
	}

	if !used {
		return changed, nil
	}
	canonical := map[string]any{bearerSchemeName: map[string]any{
		"type": "http", "scheme": "bearer", "bearerFormat": "JWT",
	}}
	components, ok := doc["components"].(map[string]any)
	if !ok {
		components = map[string]any{}
		doc["components"] = components
	}
	if !reflect.DeepEqual(components["securitySchemes"], canonical) {
		components["securitySchemes"] = canonical
		changed = true
	}
	return changed, nil
}

// eachOperation calls fn with the "METHOD /path" key of every operation in
// doc's paths, in path then bindingMethods order, so errors come out in a
// stable order. A path item holding operations outside the fixed method
// fields is an error naming its shape, before fn sees any of its operations:
// neither the security rewrite nor the requirement table can see into it, so
// its operations would keep their declared schemes at ogen and get no
// requirement entry. That fails closed, but only at request time and without
// saying why. kdex-fnnodejsgen's src/parse.ts rejects the same shapes.
func eachOperation(doc map[string]any, fn func(key string, op map[string]any) error) error {
	paths, _ := doc["paths"].(map[string]any)
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		item, ok := paths[path].(map[string]any)
		if !ok {
			continue
		}
		if _, ok := item["$ref"]; ok {
			return fmt.Errorf("path %s: a path item $ref is not supported: generation cannot see the operations it points to; declare them inline", path)
		}
		for _, field := range []string{"query", "additionalOperations"} {
			if _, ok := item[field]; ok {
				return fmt.Errorf("path %s: the OpenAPI 3.2 path item field %q is not supported: generation cannot see the operations it holds", path, field)
			}
		}
		for _, method := range bindingMethods {
			if op, ok := item[method].(map[string]any); ok {
				if err := fn(strings.ToUpper(method)+" "+path, op); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// effectiveSecurity returns the alternatives guarding the operation at key:
// its own, else the top-level ones when it has no security key or a null one,
// as ogen reads them.
func effectiveSecurity(top []any, op map[string]any, key string) ([]any, error) {
	own, present, err := securityOf(op, "security of "+key)
	if err != nil {
		return nil, err
	}
	if present {
		return own, nil
	}
	return top, nil
}

// securityOf returns holder's security alternatives (the spec's top-level
// security, or an operation's), each a map[string]any. present is false when
// the key is absent or JSON null, which ogen reads alike: the operation
// inherits the top-level security. Any other value that is not an array of
// objects is an error naming where: ogen rejects such a spec, and skipping the
// value here would drop the requirement it meant to state.
func securityOf(holder map[string]any, where string) (alts []any, present bool, err error) {
	raw, ok := holder["security"]
	if !ok || raw == nil {
		return nil, false, nil
	}
	sec, ok := raw.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%s: want an array of requirement objects, got %T", where, raw)
	}
	for i, a := range sec {
		if _, ok := a.(map[string]any); !ok {
			return nil, false, fmt.Errorf("%s: alternative %d: want an object, got %T", where, i, a)
		}
	}
	return sec, true, nil
}

// unionAlternative flattens one security alternative into a single string
// list: the strings of each scheme in sorted scheme-name order (map order is
// random, the output must be stable), first occurrence kept, duplicates
// dropped. It never returns a nil list. A scheme value that is not an array of
// strings is an error: read leniently, {"oauth2": "users:write"} would become
// a requirement any valid token satisfies.
func unionAlternative(alt map[string]any) ([]string, error) {
	names := make([]string, 0, len(alt))
	for name := range alt {
		names = append(names, name)
	}
	sort.Strings(names)

	out := []string{}
	seen := map[string]bool{}
	for _, name := range names {
		list, ok := alt[name].([]any)
		if !ok {
			return nil, fmt.Errorf("security scheme %q: want an array of strings, got %T", name, alt[name])
		}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("security scheme %q: want an array of strings, got an element of %T", name, v)
			}
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out, nil
}
