// Package certfeed is PKI's per-certificate feed to CAMP: one record per
// certificate PKI issued, so CAMP can join what it sees served on the wire
// with what PKI issued, revoked, flagged for renewal, or replaced.
//
// The CBOM feed groups certificates by issuer and algorithm and leaves out
// revoked and expired ones. That is right for an inventory and wrong for a
// lifecycle: "revoked but still served" is invisible in it.
//
// Two ways across:
//
//   - Network: CAMP calls GET /api/v1/cbom-link/certificates?since=<cursor> on
//     PKI with the re-issue credential the CBOM link already gave it (qxr_…).
//     Pages come in change order; CAMP keeps Page.Next and asks again later.
//   - Air gap: PKI exports a sealed bundle (onprem-kit qxbundle) of kind
//     BundleKind whose payload is a Snapshot of every certificate. CAMP replaces
//     what it holds for that source.
package certfeed

import "time"

// BundleKind is the qxbundle Header.Kind of a certificate snapshot.
const BundleKind = "pki-certificates"

// ContentType is the payload's encoding, in a bundle and over HTTP.
const ContentType = "application/vnd.qryptex.pki-certificates.v1+json"

// Status is the certificate's state in PKI.
type Status string

const (
	Issued  Status = "ISSUED"
	Revoked Status = "REVOKED"
	// Expired: issued, not revoked, and past notAfter.
	Expired Status = "EXPIRED"
)

// Record is one certificate as PKI knows it.
type Record struct {
	// SerialNumber is lower-case hex, no separators.
	SerialNumber string `json:"serialNumber"`
	// IssuerKeyID is the issuing CA's Subject Key Identifier in lower-case hex:
	// the certificate's Authority Key Identifier. CAMP uses it to tell
	// "issued by a connected PKI" from anything else.
	IssuerKeyID string `json:"issuerKeyId"`
	Issuer      string `json:"issuer"`
	// FingerprintSHA256 is the SHA-256 of the DER certificate, lower-case hex.
	// The join key with what CAMP sees served.
	FingerprintSHA256 string     `json:"fingerprintSha256"`
	Subject           string     `json:"subject"`
	SANs              []string   `json:"sans,omitempty"`
	NotBefore         time.Time  `json:"notBefore"`
	NotAfter          time.Time  `json:"notAfter"`
	Status            Status     `json:"status"`
	RevokedAt         *time.Time `json:"revokedAt,omitempty"`
	// RevocationReason is the RFC 5280 CRLReason code; 0 when not revoked.
	RevocationReason int `json:"revocationReason,omitempty"`
	// RenewalDueAt is when PKI's renewal check found it due; absent until then.
	RenewalDueAt *time.Time `json:"renewalDueAt,omitempty"`
	Profile      string     `json:"profile,omitempty"`
	Owner        string     `json:"owner,omitempty"`
	// ReplacedBySerial names the certificate that replaced this one (a renewal,
	// or a completed re-issue request), when PKI knows it.
	ReplacedBySerial string `json:"replacedBySerial,omitempty"`
	// ChangedAt is when any of the above last changed in PKI.
	ChangedAt time.Time `json:"changedAt"`
}

// Page is one answer from the network feed.
type Page struct {
	Certificates []Record `json:"certificates"`
	// Next is the cursor to send as ?since= next time. It is returned even when
	// the page is empty, so a caller always has one to keep.
	Next string `json:"next"`
	// More is true when another page is ready now.
	More bool `json:"more"`
}

// Snapshot is a bundle payload: every certificate, as of GeneratedAt.
type Snapshot struct {
	GeneratedAt  time.Time `json:"generatedAt"`
	Certificates []Record  `json:"certificates"`
}
