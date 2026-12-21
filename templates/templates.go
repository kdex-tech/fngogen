// Package templates holds the generator's templates, one tree per language
// backend: go/ for internal/backend/golang. They are text/template sources
// rendered from the backend's template data. See kdex-tech/fngogen#33.
package templates

import "embed"

// Go is the Go backend's tree: go/<file>.go.tmpl renders <file>.go.
//
//go:embed go/*.tmpl
var Go embed.FS
