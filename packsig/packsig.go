// Package packsig proves that a data pack (a CAMP device or PQC pack, a
// QryptoScan rule pack) was published by Qryptex.
//
// A checksum only proves a file was not damaged in transit. It says nothing
// about who wrote it. Packs arrive from outside the image (a registry pull, an
// operator upload), so a product refuses any pack that does not carry a valid
// signature from a key it trusts.
//
// # Format
//
// A detached ML-DSA-65 signature over the exact pack bytes, stored as base64.
// The signature context is the pack's kind, so a pack signed as one kind can
// never pass as another.
//
// # Keys
//
// Each product compiles in its own list of trusted public keys (ParseKeys reads
// the one-base64-key-per-line file). To rotate, add the new key, release, sign
// with it, and only then remove the old one. The private key (a 32-byte seed)
// never enters a repository; it lives beside the licence vendor keys.
package packsig

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrUntrusted means the signature does not verify against any trusted key.
var ErrUntrusted = errors.New("pack signature does not verify against any key this build trusts")

// Verify checks sig against pack for kind and returns the ID of the trusted key
// that signed it.
func Verify(keys []*mldsa.PublicKey, kind string, pack, sig []byte) (keyID string, err error) {
	opts := &mldsa.Options{Context: kind}
	for _, pub := range keys {
		if mldsa.Verify(pub, pack, sig, opts) == nil {
			return KeyID(pub.Bytes()), nil
		}
	}
	return "", ErrUntrusted
}

// DecodeSignature reads a signature file: base64, surrounding space ignored.
func DecodeSignature(text []byte) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		return nil, fmt.Errorf("the signature is not base64: %w", err)
	}
	return sig, nil
}

// EncodeSignature is the signature file's content.
func EncodeSignature(sig []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

// Sign signs pack for kind with the ML-DSA-65 key held as a 32-byte seed. Only
// vendor tools call it.
func Sign(seed []byte, kind string, pack []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	return sk.Sign(nil, pack, &mldsa.Options{Context: kind})
}

// PublicKey is the public half of a seed, for the trusted-keys file.
func PublicKey(seed []byte) (*mldsa.PublicKey, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey(), nil
}

// KeyID is a short, stable name for a public key: the first 8 bytes of its
// SHA-256, in hex.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ParseKeys reads a trusted-keys file: one base64 ML-DSA-65 public key per
// line; blank lines and lines starting with # are ignored. An empty file is
// valid and trusts nothing.
func ParseKeys(file string) ([]*mldsa.PublicKey, error) {
	var keys []*mldsa.PublicKey
	for n, line := range strings.Split(file, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return nil, fmt.Errorf("line %d is not base64", n+1)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return nil, fmt.Errorf("line %d is not an ML-DSA-65 public key", n+1)
		}
		keys = append(keys, pub)
	}
	return keys, nil
}
