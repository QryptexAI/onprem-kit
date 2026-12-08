package pqc

// Vulnerability is a CycloneDX vulnerability: a known CVE in a component the
// document lists. CAMP raises them for the crypto packages a host has
// installed (a vulnerable OpenSSL is a crypto risk a CBOM should carry).
type Vulnerability struct {
	BOMRef         string       `json:"bom-ref,omitempty"`
	ID             string       `json:"id"`
	Source         *VulnSource  `json:"source,omitempty"`
	Ratings        []VulnRating `json:"ratings,omitempty"`
	Description    string       `json:"description,omitempty"`
	Recommendation string       `json:"recommendation,omitempty"`
	Affects        []VulnAffect `json:"affects"`
	Properties     []Property   `json:"properties,omitempty"`
}

// VulnSource is where the advisory came from.
type VulnSource struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// VulnRating is one severity rating. Severity is CycloneDX's lower-case enum:
// critical, high, medium, low, info, none, unknown.
type VulnRating struct {
	Score    float64 `json:"score,omitempty"`
	Severity string  `json:"severity,omitempty"`
	Method   string  `json:"method,omitempty"` // CVSSv31, CVSSv4, other
}

// VulnAffect names an affected component by its bom-ref.
type VulnAffect struct {
	Ref string `json:"ref"`
}
