package main

// ogenVersion is the ogen fngogen generates with when the target module
// requires none: entry-point.sh reads it through `fngogen --ogen-version`. It
// must equal the version of the ogen tool in go.mod, which Dependabot bumps
// and the Dockerfile installs into the image's module cache, so codegen is
// reproducible and runs offline (TestOgenVersion_MatchesGoMod). A var, not a
// const, so a build can override it with -ldflags -X. See
// kdex-tech/fngogen#16.
var ogenVersion = "v1.27.0"
