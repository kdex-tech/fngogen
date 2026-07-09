package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/kdex-tech/fngogen/internal/backend/golang"
	"github.com/kdex-tech/fngogen/internal/core"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// run is the fngogen command. The `local` and `build-spec` subcommands run
// codegen on a developer's machine (kdex-tech/fngogen#2). Anything else, such
// as entry-point.sh's bare `fngogen --spec ...`, is the template step,
// runTemplates.
func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "local":
			return runLocal(args[1:])
		case "build-spec":
			return runBuildSpec(args[1:])
		}
	}
	return runTemplates(args)
}

// runTemplates is the template step entry-point.sh runs. With --prepare it
// rewrites the spec for ogen (core.PrepareSpecFile with the Go backend's
// golang.MarkEventStreams step) and exits. Otherwise it renders the function
// from ogen's generated server and the spec (generateTemplates).
func runTemplates(args []string) error {
	flags := flag.NewFlagSet("app", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	targetPtr := flags.String("target", "cmd", "the target directory to generate the code")
	specPtr := flags.String("spec", "api/openapi.json", "the path to the openapi spec")
	preparePtr := flags.Bool("prepare", false, "rewrite the spec for ogen before generation, then exit (see core.PrepareSpecFile)")
	apiImportPtr := flags.String("api-import", golang.DefaultAPIImport, "import path of the ogen-generated api package, for a head inside an existing module")
	ogenVersionPtr := flags.Bool("ogen-version", false, "print the ogen version fngogen generates with, then exit")

	if err := flags.Parse(args); err != nil {
		return err
	}
	if *ogenVersionPtr {
		_, err := fmt.Println(ogenVersion)
		return err
	}
	if err := golang.ValidateAPIImport(*apiImportPtr); err != nil {
		return err
	}

	if *preparePtr {
		return core.PrepareSpecFile(*specPtr, golang.MarkEventStreams)
	}

	return generateTemplates("api/oas_server_gen.go", *specPtr, *targetPtr, *apiImportPtr)
}

// generateTemplates reads ogen's generated server at serverGenPath
// (golang.ReadServer), builds the language-neutral function model from the
// prepared spec at specPath (core.Build), and renders it as Go into targetDir
// (golang.Render). Shared by runTemplates and `fngogen local`.
func generateTemplates(serverGenPath, specPath, targetDir, apiImport string) error {
	server, err := golang.ReadServer(serverGenPath)
	if err != nil {
		return err
	}

	// read the openapi spec for its security requirements and bindings
	spec, err := core.ReadSpec(specPath)
	if err != nil {
		return err
	}

	fn, warnings, err := core.Build(spec)
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	if err != nil {
		return err
	}

	return golang.Render(server, fn, golang.Options{Target: targetDir, APIImport: apiImport})
}
