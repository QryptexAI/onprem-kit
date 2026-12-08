package pqc

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestVulnerabilitiesMarshalAsCycloneDX(t *testing.T) {
	b := NewBOM(Tool{Name: "t"}, time.Unix(0, 0))
	plain, _ := json.Marshal(b)
	if strings.Contains(string(plain), "vulnerabilities") {
		t.Fatal("an empty list must be omitted")
	}
	b.Components = []Component{{Type: "library", BOMRef: "pkg/openssl@3.0.2", Name: "openssl", Version: "3.0.2"}}
	b.Vulnerabilities = []Vulnerability{{ID: "CVE-2024-5535", Source: &VulnSource{Name: "OSV"},
		Ratings: []VulnRating{{Score: 9.1, Severity: "critical", Method: "CVSSv31"}},
		Affects: []VulnAffect{{Ref: "pkg/openssl@3.0.2"}}}}
	out, _ := json.Marshal(b)
	for _, want := range []string{`"version":"3.0.2"`, `"vulnerabilities":[{"id":"CVE-2024-5535"`, `"affects":[{"ref":"pkg/openssl@3.0.2"}]`, `"severity":"critical"`} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}
