package pqc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
)

// Naming a certificate's algorithms, for every product that reads certificates.
//
// CAMP reads them off the wire and PKI issues them. For their CBOM components
// to merge, both must give the same certificate the same names, so the names
// are made here and nowhere else.
//
// CLASSICAL KEYS KEEP THE NAMES CAMP HAS ALWAYS USED: Go's algorithm name and
// the key size, "RSA-2048", "ECDSA-256", "Ed25519-256". They are what CAMP's
// inventory and its existing documents already hold, so changing them would
// split every CAMP estate's components in two.
//
// KEYS GO CANNOT PARSE ARE NAMED FROM THEIR OID. Go 1.27 parses an ML-DSA,
// SLH-DSA, Ed448 or composite certificate but reports its key algorithm as 0,
// so naming from the parsed key would call every post-quantum certificate
// "0-0". The OIDs below were read from certificates made by the OpenSSL 3.5 +
// oqs-provider build PKI ships, not copied from a specification.

// oidNames maps a SubjectPublicKeyInfo or signature OID to a name Normalise knows.
// For these algorithms the key and the signature share one OID.
var oidNames = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	// Composite ML-DSA, RFC 10073 (November 2026), all eighteen. PKI issues the
	// three ECDSA ones (.40, .46, .54) from v0.10.14; the rest are named so a
	// certificate from another CA is recognised rather than reported by OID.
	"1.3.6.1.5.5.7.6.37": "MLDSA44-RSA2048-PSS-SHA256",
	"1.3.6.1.5.5.7.6.38": "MLDSA44-RSA2048-PKCS15-SHA256",
	"1.3.6.1.5.5.7.6.39": "MLDSA44-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.40": "MLDSA44-ECDSA-P256-SHA256",
	"1.3.6.1.5.5.7.6.41": "MLDSA65-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.42": "MLDSA65-RSA3072-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.43": "MLDSA65-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.44": "MLDSA65-RSA4096-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.45": "MLDSA65-ECDSA-P256-SHA512",
	"1.3.6.1.5.5.7.6.46": "MLDSA65-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.47": "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
	"1.3.6.1.5.5.7.6.48": "MLDSA65-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.49": "MLDSA87-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.50": "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
	"1.3.6.1.5.5.7.6.51": "MLDSA87-Ed448-SHAKE256",
	"1.3.6.1.5.5.7.6.52": "MLDSA87-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.53": "MLDSA87-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.54": "MLDSA87-ECDSA-P521-SHA512",
	// FN-DSA (Falcon) under oqs-provider's identifiers: FIPS 206 has no final
	// OIDs yet. PKI issues these as a preview.
	"1.3.9999.3.11": "FN-DSA-512",
	"1.3.9999.3.14": "FN-DSA-1024",
	// oqs-provider's experimental arc: PKI's composites before RFC 10073.
	"1.3.9999.7.5": "p256_mldsa44",
	"1.3.9999.7.7": "p384_mldsa65",
	"1.3.9999.7.8": "p521_mldsa87",
	// ML-KEM certificates (RFC 9935): a key-establishment key, issued through
	// CMP's encrypted-certificate path because it cannot sign its own request.
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	"1.3.101.112":            "Ed25519",
	"1.3.101.113":            "Ed448",
}

// CertificateKeyName names the certificate's public key.
func CertificateKeyName(c *x509.Certificate) string {
	return keyName(c.PublicKey, c.RawSubjectPublicKeyInfo)
}

// PublicKeyName names a public key given as DER SubjectPublicKeyInfo (a PEM
// "PUBLIC KEY" block), exactly as CertificateKeyName names the same key inside a
// certificate. CAMP uses it for keys found on a host's disk, so a key file and
// the certificate made from it meet as one component. Empty when spki is not a
// SubjectPublicKeyInfo at all.
func PublicKeyName(spki []byte) string {
	if spkiOID(spki) == "" {
		return ""
	}
	pub, _ := x509.ParsePKIXPublicKey(spki) // nil for keys Go cannot parse: named by OID below
	return keyName(pub, spki)
}

func keyName(pub any, spki []byte) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA-%d", k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "Ed25519-256"
	}
	oid := spkiOID(spki)
	if n, ok := oidNames[oid]; ok {
		return n
	}
	// Never dropped: an unrecognised key is still a component, named by its OID
	// so two products that meet it still agree.
	return "OID " + oid
}

// CertificateSignatureNames names what the issuer's signature on the
// certificate depends on, beyond the issuer's own key.
//
// For a classical signature that is the hash: the key half is the issuing CA's
// key, which is its own component already. A post-quantum, EdDSA or composite
// signature has no separate hash to name, so it is named as itself.
func CertificateSignatureNames(c *x509.Certificate) []string {
	if n := SignatureNamesForGoName(c.SignatureAlgorithm.String()); n != nil {
		return n
	}
	oid := signatureOID(c.Raw)
	if n, ok := oidNames[oid]; ok {
		return []string{n}
	}
	if oid == "" {
		return nil
	}
	return []string{"OID " + oid}
}

// SignatureNamesForGoName is CertificateSignatureNames for a classical signature
// known only by Go's x509.SignatureAlgorithm.String() ("SHA256-RSA",
// "ECDSA-SHA384"), which is what CAMP's probes record. Nil for anything else: a
// post-quantum signature Go cannot name, which only the certificate itself can.
func SignatureNamesForGoName(name string) []string {
	var alg x509.SignatureAlgorithm
	for _, a := range classicalSignatures {
		if a.String() == name {
			alg = a
		}
	}
	switch alg {
	case x509.MD5WithRSA:
		return []string{"MD5"}
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		return []string{"SHA-1"}
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256:
		return []string{"SHA-256"}
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		return []string{"SHA-384"}
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		return []string{"SHA-512"}
	case x509.PureEd25519:
		return []string{"Ed25519"}
	}
	return nil
}

var classicalSignatures = []x509.SignatureAlgorithm{
	x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1,
	x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256,
	x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384,
	x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512, x509.PureEd25519,
}

func spkiOID(raw []byte) string {
	var spki struct {
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(raw, &spki); err != nil {
		return ""
	}
	return spki.Algorithm.OID.String()
}

// signatureOID reads the outer signatureAlgorithm, which Go leaves unnamed for
// the algorithms it does not know.
func signatureOID(raw []byte) string {
	var cert struct {
		TBS       asn1.RawValue
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(raw, &cert); err != nil {
		return ""
	}
	return cert.Algorithm.OID.String()
}
