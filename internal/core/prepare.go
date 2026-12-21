package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// PrepareStep is a backend's own preparation of a decoded spec, run by
// PrepareSpec after the security rewrite. It edits doc in place and reports
// whether it changed anything.
type PrepareStep func(doc map[string]any) bool

// PrepareSpec rewrites security to what the function checks, under the one
// bearer scheme (see bearerOnlySecurity), refusing the declarations admission
// refuses, then runs each backend step on the result, in order (for Go:
// golang.MarkEventStreams). A refusal fails the whole preparation. When
// nothing was rewritten or changed by a step, the input is returned unchanged
// (byte-for-byte), so the step is invisible to every function that needs
// none of it; otherwise the spec is re-encoded once.
func PrepareSpec(spec []byte, steps ...PrepareStep) ([]byte, bool, error) {
	doc, err := DecodeSpec(spec)
	if err != nil {
		return nil, false, err
	}

	changed, err := bearerOnlySecurity(doc)
	if err != nil {
		return nil, false, err
	}
	for _, step := range steps {
		changed = step(doc) || changed
	}

	if !changed {
		return spec, false, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// ReadSpec reads and decodes (see DecodeSpec) the OpenAPI document at path,
// for Build.
func ReadSpec(path string) (map[string]any, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeSpec(content)
}

// DecodeSpec decodes an OpenAPI document for rewriting or reading, keeping
// every number as its json.Number literal. Decoded as float64, a number above
// 2^53 is rounded and re-encodes changed: int64's maximum comes back as
// 9223372036854776000, which ogen rejects as out of range, and a large enum
// value silently becomes another. Like json.Unmarshal, it rejects trailing
// data after the document.
func DecodeSpec(spec []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(spec))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid JSON: data after the top-level value")
	}
	return doc, nil
}

// PrepareSpecFile applies PrepareSpec, with the backend's steps, to the spec
// at path (`--prepare`), rewriting the file only when something changed. A
// refusal leaves the file as it was.
func PrepareSpecFile(path string, steps ...PrepareStep) error {
	spec, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, changed, err := PrepareSpec(spec, steps...)
	if err != nil || !changed {
		return err
	}
	return os.WriteFile(path, out, 0644)
}
