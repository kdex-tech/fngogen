package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBuild: the model holds the requirement table, the bindings, the routes
// that need binding, and whether anything is secured, as the builders that
// make them decide.
func TestBuild(t *testing.T) {
	fn, warnings, err := Build(mustDoc(t, `{"paths":{
		"/a/{id}":{"get":{"security":[{"bearer":["stores:{id}:read"]}],
			"x-entitlement-binding":{"id":[{"in":"path","name":"id"}]}}},
		"/b":{"get":{"security":[{},{"oauth2":["x"]}]},"put":{"security":[]}},
		"/c":{"get":{"x-entitlement-binding":"id"}}}}`))
	require.NoError(t, err)
	assert.Equal(t, &Function{
		Requirements: map[string][][]string{
			"GET /a/{id}": {{"stores:{id}:read"}},
			"GET /b":      {{"x"}},
		},
		Bindings: map[string]map[string][]BindingSource{
			"GET /a/{id}": {"id": {{In: "path", Name: "id"}}},
			"GET /c":      nil,
		},
		PlaceholderRoutes: []string{"GET /a/{id}"},
	}, fn)
	assert.True(t, fn.Secured())
	assert.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "GET /c: invalid x-entitlement-binding")
}

// TestBuild_Unsecured: a spec whose operations admit every caller builds an
// unsecured model with no routes to bind.
func TestBuild_Unsecured(t *testing.T) {
	fn, warnings, err := Build(mustDoc(t, `{"paths":{"/x":{"get":{},"put":{"security":[{}]}}}}`))
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.False(t, fn.Secured())
	assert.Empty(t, fn.Requirements)
	assert.Equal(t, []string{}, fn.PlaceholderRoutes)
}

// TestBuild_RefusalKeepsWarnings: a refused security declaration fails the
// build, and the warnings found before it are still returned.
func TestBuild_RefusalKeepsWarnings(t *testing.T) {
	fn, warnings, err := Build(mustDoc(t, `{"paths":{"/x":{"get":{
		"security":[{"oidc":[]}],"x-entitlement-binding":"id"}}}}`))
	assert.Nil(t, fn)
	assert.ErrorContains(t, err, `GET /x security[0]: scheme "oidc" is not supported`)
	assert.Len(t, warnings, 1)
}
