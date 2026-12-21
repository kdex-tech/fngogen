// Package core is the language-neutral half of the generator: it reads a
// KDexFunction's OpenAPI spec, prepares it (PrepareSpec, `--prepare`), and
// builds the Function model (Build) that a language backend renders. Every
// decision that two backends must agree on is made here, once: the security
// scheme model and its refusals, the per-operation requirement table, the
// placeholder bindings and the routes that need them. A backend adds only
// what its language needs (for Go: ogen's SSE marking as a PrepareStep,
// ogen's signatures, the templates, gofmt). See kdex-tech/fngogen#33.
package core

// Function is the model of one function's generated server: what it must
// authorize, and how. It holds no language-specific detail. Routes are keyed
// "METHOD /path": the upper-case HTTP method, one space, then the path as
// the spec declares it, the key host-manager's gate uses too.
//
// A backend must take its Function only from Build. The fields stay exported
// because a backend copies them into its own template data; a Function built
// or edited by hand skips Build's refusals.
type Function struct {
	// Requirements is the authorization table: for each secured route, its
	// security alternatives in declaration order, each the list of
	// requirement strings checked against the FAT's entitlements claim;
	// satisfying any one alternative admits the call. A route whose
	// effective security admits no token on its own ({} only, or []) has no
	// entry, and {} alternatives are dropped beside non-empty ones. Never a
	// nil alternative. See operationRequirements.
	Requirements map[string][][]string
	// Bindings is every route's x-entitlement-binding: for each placeholder
	// key, the chain of request sources its value is read from, first match
	// wins. A route whose declaration is malformed maps to a nil spec,
	// which binds nothing, so its placeholders fail closed; a valid but
	// empty declaration is omitted. See entitlementBindings.
	Bindings map[string]map[string][]BindingSource
	// PlaceholderRoutes are the routes of Requirements, sorted, one of whose
	// requirement strings holds a "{": the only routes whose requests need
	// their placeholders bound. See placeholderRoutes.
	PlaceholderRoutes []string
}

// Secured reports whether some route has a Requirements entry: the function
// must then verify FATs (and needs AUDIENCE, FUNCTION_BASEPATH, ISSUER and
// JWKS_URL at startup), and it requires the function grant,
// functions:<FUNCTION_BASEPATH>:read, of any token holding entitlements.
// Otherwise it serves every route anonymously. It is derived from the table,
// so it cannot disagree with it.
func (f *Function) Secured() bool {
	return len(f.Requirements) > 0
}

// Build builds the Function model of spec (decoded by DecodeSpec or
// ReadSpec; prepared or not, the model is the same). It returns the
// warnings found on the way, one line each, even with an error: a malformed
// x-entitlement-binding is a warning, not an error (see
// entitlementBindings). A security declaration the scheme model refuses,
// or one it cannot read, is an error (see operationRequirements).
//
// A backend must take its Function only from Build: Build is where the
// scheme model's refusals run, and a Function built by hand skips them.
func Build(spec map[string]any) (*Function, []string, error) {
	bindings, warnings := entitlementBindings(spec)
	requirements, err := operationRequirements(spec)
	if err != nil {
		return nil, warnings, err
	}
	return &Function{
		Requirements:      requirements,
		Bindings:          bindings,
		PlaceholderRoutes: placeholderRoutes(requirements),
	}, warnings, nil
}
