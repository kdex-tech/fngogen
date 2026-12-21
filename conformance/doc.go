// Package conformance is the language-neutral conformance suite of the
// functions fngogen generates (kdex-tech/fngogen#33). One probe matrix,
// written as data in cases/*.json, runs over HTTP against the generated
// function server of every language backend and asserts its authorization
// decisions: the status, and where the contract fixes them, the denial body,
// Retry-After, what the handler was told about the caller, and that no claim
// value or token reaches the function's log.
//
// A backend joins the suite with a Driver (driver_test.go): how to generate
// a function from a spec, with a stub implementation, and how to start its
// server. The cases do not change per language. See docs/conformance.md.
package conformance
