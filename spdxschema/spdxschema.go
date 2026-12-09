// Package spdxschema checks a document against the official SPDX 3.0.1 JSON
// Schema, as cdxschema does for CycloneDX. Import it from tests only.
//
// schema/spdx-json-schema.json is copied unmodified from
// https://spdx.org/schema/3.0.1/spdx-json-schema.json. The JSON Schema checks the
// shape (classes, properties, types); SPDX's full model is also defined in
// OWL/SHACL, which this does not run.
package spdxschema

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Version is the SPDX version the embedded schema is for.
const Version = "3.0.1"

//go:embed schema/spdx-json-schema.json
var raw []byte

const id = "https://spdx.org/schema/3.0.1/spdx-json-schema.json"

var (
	once     sync.Once
	compiled *jsonschema.Schema
	errLoad  error
)

func load() (*jsonschema.Schema, error) {
	once.Do(func() {
		c := jsonschema.NewCompiler()
		c.AssertFormat()
		c.UseRegexpEngine(compileRegexp)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			errLoad = err
			return
		}
		if errLoad = c.AddResource(id, doc); errLoad != nil {
			return
		}
		compiled, errLoad = c.Compile(id)
	})
	return compiled, errLoad
}

// Validate reports whether doc is a valid SPDX 3.0.1 JSON-LD document. The
// error, when there is one, lists every violation with its JSON location.
func Validate(doc []byte) error {
	s, err := load()
	if err != nil {
		return fmt.Errorf("loading the SPDX schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	if err := s.Validate(inst); err != nil {
		return fmt.Errorf("not valid SPDX %s: %s", Version, strings.TrimSpace(fmt.Sprintf("%#v", err)))
	}
	return nil
}

// iriPattern is the schema's one pattern Go cannot compile: an IRI is
// something:something and not a blank node (_:x). The lookahead is spelled out
// in code instead, so the schema file stays exactly as published.
const iriPattern = `^(?!_:).+:.+`

type notBlankNodeIRI struct{}

func (notBlankNodeIRI) String() string { return iriPattern }
func (notBlankNodeIRI) MatchString(s string) bool {
	i := strings.Index(s, ":")
	return !strings.HasPrefix(s, "_:") && i > 0 && i < len(s)-1
}

func compileRegexp(p string) (jsonschema.Regexp, error) {
	if p == iriPattern {
		return notBlankNodeIRI{}, nil
	}
	return regexp.Compile(p)
}
