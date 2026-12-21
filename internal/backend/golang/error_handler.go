package golang

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// generatedFileNames are the files fngogen overwrites on every run; the
// author owns every other .go file of the target directory.
var generatedFileNames = map[string]bool{"main.go": true, "default.go": true}

// refuseAuthorErrorHandler fails the generation of a secured function whose
// hand-written files call WithErrorHandler. The generated main.go applies
// api.WithErrorHandler(SecurityErrorHandler) after ServerOptions(), so that
// the security answers (401, 403, 503 with Retry-After) always win; an
// author's handler passed there would silently stop being called. Its place
// is NonSecurityErrorHandler. A file that doesn't parse is left to the
// compiler. See kdex-tech/fngogen#21.
func refuseAuthorErrorHandler(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || generatedFileNames[name] {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "WithErrorHandler" {
				found = append(found, fset.Position(call.Pos()).String())
			}
			return true
		})
	}
	if len(found) == 0 {
		return nil
	}
	sort.Strings(found)
	return fmt.Errorf("%s: WithErrorHandler in a secured function: the generated SecurityErrorHandler is applied after ServerOptions() and replaces it, "+
		"so it would never be called. Remove it, and set NonSecurityErrorHandler (declared in main.go) to handle the errors that aren't security errors",
		strings.Join(found, ", "))
}
