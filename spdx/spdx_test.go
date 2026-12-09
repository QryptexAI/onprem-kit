package spdx

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/QryptexAI/onprem-kit/pqc"
	"github.com/QryptexAI/onprem-kit/spdxschema"
)

// A BOM with every kind of component a product emits, and a vulnerability.
func sample() pqc.BOM {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	b := pqc.NewBOM(pqc.Tool{Vendor: "QryptexAI", Name: "test", Version: "v0"}, now)
	b.Metadata.Properties = []pqc.Property{{Name: "qryptex:coverage", Value: "1"}}
	for _, name := range []string{"RSA-2048", "mldsa65", "AES-256-GCM"} {
		a, _ := pqc.Normalise(name)
		c := pqc.NewComponent(a, []pqc.Function{pqc.Sign})
		c.Evidence = &pqc.Evidence{Occurrences: []pqc.Occurrence{{Location: "src/x.go", Line: 12,
			AdditionalContext: pqc.Context{{Name: "agility", Value: "HARDCODED"}}}}}
		b.Components = append(b.Components, c)
	}
	f := pqc.CertificateFacts{Subject: "CN=www.acme.test", IssuerCN: "Acme Issuing", Serial: "42",
		NotBefore: now, NotAfter: now.AddDate(1, 0, 0), KeyName: "RSA-2048", KeyBits: 2048,
		SignatureName: "SHA-256", Fingerprint: strings.Repeat("AB", 32), SPKI: strings.Repeat("cd", 32)}
	b.Components = append(b.Components, pqc.NewCertificateComponent(f), *pqc.NewPublicKeyComponent(f),
		pqc.NewManagedKeyComponent(pqc.ManagedKey{Namespace: "kms", ID: "k1", Type: "private-key", State: "active", Algorithm: "RSA-3072", Size: 3072, Created: now}),
		pqc.NewProtocolComponent("tls", "1.3", []pqc.CipherSuite{{Name: "TLS_AES_256_GCM_SHA384"}}, nil),
		pqc.Component{Type: "library", BOMRef: "pkg/openssl@1.1.1k", Name: "openssl", Version: "1.1.1k"})
	b.Vulnerabilities = []pqc.Vulnerability{{ID: "CVE-2024-0001", Description: "x",
		Ratings: []pqc.VulnRating{{Severity: "high", Score: 7.5, Method: "CVSSv31"}},
		Affects: []pqc.VulnAffect{{Ref: "pkg/openssl@1.1.1k"}}}}
	return b
}

func TestWriteIsValidSPDX(t *testing.T) {
	doc, err := Write(sample(), Options{Subject: "Acme estate"})
	if err != nil {
		t.Fatal(err)
	}
	if err := spdxschema.Validate(doc); err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
}

func TestMapping(t *testing.T) {
	doc, _ := Write(sample(), Options{Subject: "Acme estate"})
	var d struct {
		Graph []map[string]any `json:"@graph"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	types := map[string]int{}
	var cert, lib, rsa map[string]any
	ids := map[string]bool{}
	for _, e := range d.Graph {
		types[e["type"].(string)]++
		if id, _ := e["spdxId"].(string); id != "" {
			if ids[id] {
				t.Errorf("spdxId %s used twice", id)
			}
			ids[id] = true
		}
		switch e["name"] {
		case "CN=www.acme.test":
			cert = e
		case "openssl":
			lib = e
		case "RSA-2048", "RSA":
			rsa = e
		}
	}
	if types["SpdxDocument"] != 1 || types["software_Sbom"] != 1 || types["security_Vulnerability"] != 1 || types["software_File"] != 1 {
		t.Errorf("types: %v", types)
	}
	if cert["contentType"] != "application/pkix-cert" || cert["validUntilTime"] != "2027-12-10T00:00:00Z" {
		t.Errorf("certificate: %v", cert)
	}
	if h, _ := cert["verifiedUsing"].([]any); len(h) != 1 || h[0].(map[string]any)["hashValue"] != strings.Repeat("ab", 32) {
		t.Errorf("certificate hash: %v", cert["verifiedUsing"])
	}
	if lib["software_primaryPurpose"] != "library" || lib["software_packageVersion"] != "1.1.1k" {
		t.Errorf("library: %v", lib)
	}
	if rsa == nil || !strings.Contains(string(mustJSON(rsa)), "cdx:evidence:occurrence") || !strings.Contains(string(mustJSON(rsa)), "src/x.go:12 (agility=HARDCODED)") {
		t.Errorf("algorithm properties: %s", mustJSON(rsa))
	}
	if !strings.Contains(string(doc), "LOSSY") || !strings.Contains(string(doc), "hasAssociatedVulnerability") {
		t.Error("the lossy notice and the vulnerability link must be there")
	}
	// Every id an element lists is an element in the graph.
	for _, e := range d.Graph {
		if e["type"] != "software_Sbom" {
			continue
		}
		for _, id := range e["element"].([]any) {
			if !ids[id.(string)] {
				t.Errorf("sbom lists %s, which is not in the graph", id)
			}
		}
	}
}

func TestEmptyBOMIsValid(t *testing.T) {
	doc, err := Write(pqc.NewBOM(pqc.Tool{Name: "x"}, time.Now()), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := spdxschema.Validate(doc); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
