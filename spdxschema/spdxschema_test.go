package spdxschema

import "testing"

func TestIRIPattern(t *testing.T) {
	r := notBlankNodeIRI{}
	for s, want := range map[string]bool{"https://x/y": true, "urn:a": true, "_:b": false, "nocolon": false, ":x": false, "x:": false} {
		if r.MatchString(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestRefusesAnInvalidDocument(t *testing.T) {
	if Validate([]byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_Package","spdxId":"_:x"}]}`)) == nil {
		t.Error("a package with a blank-node id and no creationInfo was accepted")
	}
}
