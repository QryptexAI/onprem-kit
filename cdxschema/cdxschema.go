// Package cdxschema checks a document against the official CycloneDX JSON Schema,
// for the version the document declares (1.6 or 1.7). It exists so the claim in
// pqc ("conformance is checked against the official JSON Schema") is true: every
// product's tests validate the CBOM it exports, and CAMP's validate the
// organisation-wide one too.
//
// Import it from tests only. Nothing at runtime should depend on it: a product
// builds a CBOM from pqc's types, and this proves those types serialise to a
// valid document.
//
// The schema files are copied unmodified from github.com/CycloneDX/specification:
//
//	schema/1.6/  tag 1.6.1: bom-1.6.schema.json, spdx.schema.json, jsf-0.82.schema.json
//	schema/1.7/  tag 1.7.2: bom-1.7.schema.json and the three it references,
//	             spdx, jsf-0.82 and cryptography-defs
//
// Each version is compiled on its own: the two tags ship different spdx.schema.json
// files under the same $id. To move to a later patch, replace one folder's files
// from the same tag and update SchemaTags.
package cdxschema

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// SchemaTags are the CycloneDX specification tags the embedded schemas came from,
// by spec version.
var SchemaTags = map[string]string{"1.6": "1.6.1", "1.7": "1.7.2"}

// SchemaTag is the tag of the newest embedded schema: the version the kit writes.
// Kept for callers that report one version.
const SchemaTag = "1.7.2"

//go:embed schema/1.6/*.json schema/1.7/*.json
var files embed.FS

// The $id each bom schema declares, and the base its relative $refs resolve against.
const base = "http://cyclonedx.org/schema/"

type compiledSchema struct {
	once   sync.Once
	schema *jsonschema.Schema
	err    error
}

var schemas = map[string]*compiledSchema{"1.6": {}, "1.7": {}}

func load(version string) (*jsonschema.Schema, error) {
	cs, ok := schemas[version]
	if !ok {
		return nil, fmt.Errorf("CycloneDX %q is not a version this checks (1.6, 1.7)", version)
	}
	cs.once.Do(func() {
		c := jsonschema.NewCompiler()
		// Formats are asserted: a timestamp that is not date-time or a URL that is
		// not an IRI is a real defect in an exported document.
		c.AssertFormat()
		entries, err := files.ReadDir("schema/" + version)
		if err != nil {
			cs.err = err
			return
		}
		for _, e := range entries {
			raw, err := files.ReadFile("schema/" + version + "/" + e.Name())
			if err != nil {
				cs.err = err
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				cs.err = fmt.Errorf("%s: %w", e.Name(), err)
				return
			}
			if err := c.AddResource(base+e.Name(), doc); err != nil {
				cs.err = fmt.Errorf("%s: %w", e.Name(), err)
				return
			}
		}
		cs.schema, cs.err = c.Compile(base + "bom-" + version + ".schema.json")
	})
	return cs.schema, cs.err
}

// Validate reports whether doc is a valid CycloneDX document of the version its
// specVersion names. The error, when there is one, lists every violation with its
// JSON location.
func Validate(doc []byte) error {
	var head struct {
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(doc, &head); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	return ValidateAs(head.SpecVersion, doc)
}

// ValidateAs checks doc against one version's schema, whatever it declares.
func ValidateAs(version string, doc []byte) error {
	s, err := load(version)
	if err != nil {
		return fmt.Errorf("loading the CycloneDX schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	if err := s.Validate(inst); err != nil {
		return fmt.Errorf("not valid CycloneDX %s: %s", SchemaTags[version], strings.TrimSpace(fmt.Sprintf("%#v", err)))
	}
	return nil
}
