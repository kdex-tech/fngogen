package core

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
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

// location names where a security block sits, for error messages: topLevel,
// or an operation's "METHOD /path" key.
type location string

// topLevel is the location of the spec's top-level security.
const topLevel location = "top-level"

// security is how an error names the block itself: "top-level security", or
// "security of METHOD /path".
func (l location) security() string {
	if l == topLevel {
		return "top-level security"
	}
	return "security of " + string(l)
}

// alternative is one security requirement object, checked and typed: each
// scheme name's strings, never a nil list.
type alternative map[string][]string

// functionAlternatives applies the scheme model to sec, the security
// alternatives found at loc, and returns those the function checks, in
// declaration order: {} stays, an alternative holding an apiKey scheme is
// dropped, a bearer or oauth2 one is kept. It refuses, naming the location
// and the alternative's index, an oidc (or openIdConnect) scheme, any scheme
// name other than bearer, oauth2 and the three apiKey ones (the gate fills no
// other slot, so reading one as bearer would admit what the gate refuses),
// and an alternative that mixes an apiKey scheme with bearer or oauth2. For
// an operation's effective security (operation true) it also refuses a
// non-empty sec left with no alternative, which nothing could satisfy.
//
// The checks run in nexus-manager's order (checkOperationSecurity), so a spec
// breaking several rules gets the same first error from both: one
// alternative at a time, its scheme values (see typedAlternative), then its
// names in sorted order, then the mixed check; the every-alternative-apiKey
// check last. securityOf has checked the whole array's shape before. After
// the location ("METHOD /path" or "top-level" here,
// "spec.api.paths[/path].method" there) the messages are word for word the
// same. This is defence in depth. A malformed scheme value is an error even
// in an alternative that is dropped. See kdex-tech/fngogen#25.
func functionAlternatives(loc location, sec []map[string]any, operation bool) ([]alternative, error) {
	kept := []alternative{}
	for i, raw := range sec {
		alt, err := typedAlternative(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", loc.security(), err)
		}
		var apiKey, checked string
		for _, name := range slices.Sorted(maps.Keys(alt)) {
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

// securityModel is what one walk over a spec's security found, for both
// bearerOnlySecurity (--prepare) and operationRequirements: every block
// checked, and the alternatives the function checks.
type securityModel struct {
	// topPresent is whether the spec has a top-level security (not absent,
	// not null); top is its kept alternatives.
	topPresent bool
	top        []alternative
	// ops is every operation, in eachOperation's order.
	ops []operationSecurity
}

// operationSecurity is one operation's part of a securityModel.
type operationSecurity struct {
	// key is the operation's "METHOD /path".
	key string
	// op is the operation object itself, for the rewrite.
	op map[string]any
	// own is whether the operation has its own security (not absent, not
	// null); otherwise it inherits the top-level one.
	own bool
	// kept is the kept alternatives of its effective security.
	kept []alternative
}

// checkSecurity walks the spec's security once: the top-level block (see
// securityOf and functionAlternatives), then every operation's effective
// security, so an error names the operation an unsatisfiable inherited
// requirement would guard. A path item it cannot see into is an error (see
// eachOperation).
func checkSecurity(doc map[string]any) (*securityModel, error) {
	top, present, err := securityOf(doc, topLevel)
	if err != nil {
		return nil, err
	}
	m := &securityModel{topPresent: present}
	if m.top, err = functionAlternatives(topLevel, top, false); err != nil {
		return nil, err
	}
	err = eachOperation(doc, func(key string, op map[string]any) error {
		sec, own, err := securityOf(op, location(key))
		if err != nil {
			return err
		}
		if !own {
			sec = top
		}
		kept, err := functionAlternatives(location(key), sec, true)
		if err != nil {
			return err
		}
		m.ops = append(m.ops, operationSecurity{key: key, op: op, own: own, kept: kept})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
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
	m, err := checkSecurity(doc)
	if err != nil {
		return false, err
	}
	changed := false
	used := false
	rewrite := func(holder map[string]any, kept []alternative) {
		out := make([]any, len(kept))
		for i, alt := range kept {
			if len(alt) == 0 {
				out[i] = map[string]any{}
				continue
			}
			used = true
			scopes := alt.union()
			list := make([]any, len(scopes))
			for j, s := range scopes {
				list[j] = s
			}
			out[i] = map[string]any{bearerSchemeName: list}
		}
		if !reflect.DeepEqual(holder["security"], out) {
			holder["security"] = out
			changed = true
		}
	}

	if m.topPresent {
		rewrite(doc, m.top)
	}
	for _, o := range m.ops {
		if o.own {
			rewrite(o.op, o.kept)
		}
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

// securityOf returns holder's security alternatives (the spec's top-level
// security, at topLevel, or an operation's), each an object. present is
// false when the key is absent or JSON null, which ogen reads alike: the
// operation inherits the top-level security. Any other value that is not an
// array of objects is an error naming loc: ogen rejects such a spec, and
// skipping the value here would drop the requirement it meant to state.
func securityOf(holder map[string]any, loc location) (alts []map[string]any, present bool, err error) {
	raw, ok := holder["security"]
	if !ok || raw == nil {
		return nil, false, nil
	}
	sec, ok := raw.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%s: want an array of requirement objects, got %T", loc.security(), raw)
	}
	alts = make([]map[string]any, len(sec))
	for i, a := range sec {
		alt, ok := a.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("%s: alternative %d: want an object, got %T", loc.security(), i, a)
		}
		alts[i] = alt
	}
	return alts, true, nil
}

// typedAlternative checks one security alternative's scheme values, in
// sorted scheme-name order, and returns it typed. A scheme value that is not
// an array of strings is an error: read leniently, {"oauth2": "users:write"}
// would become a requirement any valid token satisfies.
func typedAlternative(raw map[string]any) (alternative, error) {
	alt := make(alternative, len(raw))
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		list, ok := raw[name].([]any)
		if !ok {
			return nil, fmt.Errorf("security scheme %q: want an array of strings, got %T", name, raw[name])
		}
		strs := make([]string, len(list))
		for i, v := range list {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("security scheme %q: want an array of strings, got an element of %T", name, v)
			}
			strs[i] = s
		}
		alt[name] = strs
	}
	return alt, nil
}

// union flattens the alternative into a single string list: the strings of
// each scheme in sorted scheme-name order (map order is random, the output
// must be stable), first occurrence kept, duplicates dropped. It never
// returns a nil list.
func (alt alternative) union() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(alt)) {
		for _, s := range alt[name] {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}
