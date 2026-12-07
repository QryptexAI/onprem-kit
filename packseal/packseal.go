// Package packseal encrypts files so that only one installation can open them:
// the one holding the private key of the service certificate it was sealed to.
//
// Qryptex seals the packs it sends a paid installation (CAMP
// docs/DESIGN-pack-delivery.md) to the certificate that installation put in its
// licence request. The installation opens them with its TLS private key, which
// never leaves it. Nothing new is set up on either side.
//
// It ENCRYPTS; it does not vouch. The files inside are signed on their own (the
// packs' ML-DSA signatures), and the opener must still verify them. A sealed file
// is only as trustworthy as the signatures inside it.
//
// A sealed file (.qpk) is a tar of:
//
//	header.json   what is inside, and which key it is for (authenticated, not secret)
//	key           RSA only: the content key, wrapped with RSA-OAEP-SHA256
//	payload       the files, as a gzipped tar, encrypted
//
// Algorithms, by the certificate's key:
//
//	EC P-256 / P-384 / P-521   HPKE (RFC 9180): DHKEM on that curve, HKDF-SHA256/384/512, AES-256-GCM
//	RSA ≥ 2048 bits            RSA-OAEP-SHA256 wraps a random AES-256-GCM key
//	anything else              refused (Ed25519 and ML-DSA keys can only sign)
//
// The header is bound in: it is the HPKE info, or the AES-GCM additional data, so
// changing a byte of it makes the file unopenable.
package packseal

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

// Format names this layout in every header.
const Format = "qryptex-packseal/1"

// label separates this use of a TLS key from every other: it prefixes the HPKE
// info and is the RSA-OAEP label, so nothing from another protocol opens here.
const label = "qryptex/packseal/v1"

const (
	AlgP256 = "HPKE-DHKEM-P256-HKDF-SHA256-AES256GCM"
	AlgP384 = "HPKE-DHKEM-P384-HKDF-SHA384-AES256GCM"
	AlgP521 = "HPKE-DHKEM-P521-HKDF-SHA512-AES256GCM"
	AlgRSA  = "RSA-OAEP-SHA256-AES256GCM"
)

// Limits on what Open reads: a pack is a few hundred KB.
const (
	MaxSealed  = 64 << 20
	MaxContent = 256 << 20
	minRSABits = 2048
)

var (
	// ErrCannotReceive: the certificate's key cannot be encrypted to.
	ErrCannotReceive = errors.New("this certificate's key can only sign, so nothing can be encrypted to it")
	// ErrNotForThisInstall: none of the keys given is the one it was sealed to.
	ErrNotForThisInstall = errors.New("this file was sealed for another installation, or for a certificate key this one no longer holds")
	// ErrCorrupt: the file is not a sealed file, or was changed after sealing.
	ErrCorrupt = errors.New("this is not a sealed file, or it was changed after it was sealed")
)

// Entry describes one file inside, in the header.
type Entry struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

// Header is the readable part of a sealed file.
type Header struct {
	Format string `json:"format"`
	Alg    string `json:"alg"`
	// Recipient is the SHA-256 of the recipient's SubjectPublicKeyInfo: the
	// KEY, not the certificate, so a certificate renewed on the same key still
	// opens what was sealed before the renewal.
	Recipient string    `json:"recipient"`
	Subject   string    `json:"subject"` // the certificate's CN, for people reading it
	Created   time.Time `json:"created"`
	Files     []Entry   `json:"files"`
}

// Seal encrypts files to the public key of certPEM (the first certificate in it).
func Seal(files map[string][]byte, certPEM []byte, now time.Time) ([]byte, error) {
	cert, err := firstCert(certPEM)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("nothing to seal")
	}
	h := Header{Format: Format, Recipient: keyID(cert.RawSubjectPublicKeyInfo),
		Subject: cert.Subject.CommonName, Created: now.UTC()}
	var pub hpke.PublicKey
	var kdf hpke.KDF
	var rsaPub *rsa.PublicKey
	switch k := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		h.Alg, kdf, err = ecSuite(k.Curve.Params().Name)
		if err != nil {
			return nil, err
		}
		ek, err := k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCannotReceive, err)
		}
		if pub, err = hpke.NewDHKEMPublicKey(ek); err != nil {
			return nil, err
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("%w: an RSA key of %d bits is too short to encrypt to", ErrCannotReceive, k.N.BitLen())
		}
		h.Alg, rsaPub = AlgRSA, k
	default:
		return nil, fmt.Errorf("%w (%T)", ErrCannotReceive, cert.PublicKey)
	}

	plain, entries, err := pack(files)
	if err != nil {
		return nil, err
	}
	h.Files = entries
	header, _ := json.Marshal(h)
	ad := append([]byte(label+"\x00"), header...)

	var wrapped, sealed []byte
	if rsaPub != nil {
		cek := make([]byte, 32)
		_, _ = rand.Read(cek)
		if wrapped, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPub, cek, []byte(label)); err != nil {
			return nil, err
		}
		sealed, err = gcmSeal(cek, plain, ad)
	} else {
		sealed, err = hpke.Seal(pub, kdf, hpke.AES256GCM(), ad, plain)
	}
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	add := func(name string, b []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: h.Created})
		_, _ = tw.Write(b)
	}
	add("header.json", header)
	if wrapped != nil {
		add("key", wrapped)
	}
	add("payload", sealed)
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Inspect reads the header without opening anything: what is inside and who it
// is for. The header is only trustworthy once Open has succeeded.
func Inspect(sealed []byte) (Header, error) {
	p, err := parse(sealed)
	return p.header, err
}

// Open decrypts sealed with whichever of keys it was sealed to (an installation
// passes its current TLS key and the one before it), checks every file against
// the header, and returns the files.
func Open(sealed []byte, keys ...crypto.PrivateKey) (map[string][]byte, Header, error) {
	p, err := parse(sealed)
	if err != nil {
		return nil, Header{}, err
	}
	key, err := pick(p.header.Recipient, keys)
	if err != nil {
		return nil, p.header, err
	}
	ad := append([]byte(label+"\x00"), p.raw...)

	var plain []byte
	switch p.header.Alg {
	case AlgP256, AlgP384, AlgP521:
		k, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, p.header, ErrCorrupt
		}
		_, kdf, err := ecSuite(k.Curve.Params().Name)
		if err != nil {
			return nil, p.header, err
		}
		ek, err := k.ECDH()
		if err != nil {
			return nil, p.header, err
		}
		priv, err := hpke.NewDHKEMPrivateKey(ek)
		if err != nil {
			return nil, p.header, err
		}
		if plain, err = hpke.Open(priv, kdf, hpke.AES256GCM(), ad, p.payload); err != nil {
			return nil, p.header, ErrCorrupt
		}
	case AlgRSA:
		k, ok := key.(*rsa.PrivateKey)
		if !ok || p.key == nil {
			return nil, p.header, ErrCorrupt
		}
		cek, err := rsa.DecryptOAEP(sha256.New(), nil, k, p.key, []byte(label))
		if err != nil {
			return nil, p.header, ErrCorrupt
		}
		if plain, err = gcmOpen(cek, p.payload, ad); err != nil {
			return nil, p.header, ErrCorrupt
		}
	default:
		return nil, p.header, fmt.Errorf("%w: unknown algorithm %q", ErrCorrupt, p.header.Alg)
	}

	files, err := unpack(plain)
	if err != nil {
		return nil, p.header, err
	}
	// The header was authenticated with the payload, so a mismatch here is a
	// sealing bug rather than tampering; still, never return what it does not list.
	if len(files) != len(p.header.Files) {
		return nil, p.header, ErrCorrupt
	}
	for _, e := range p.header.Files {
		b, ok := files[e.Name]
		if !ok || len(b) != e.Size || sum(b) != e.SHA256 {
			return nil, p.header, ErrCorrupt
		}
	}
	return files, p.header, nil
}

// CanReceive says whether certPEM's key can be sealed to, and if not, why. It
// is what a sender's screen shows before offering to send.
func CanReceive(certPEM []byte) error {
	cert, err := firstCert(certPEM)
	if err != nil {
		return err
	}
	switch k := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		_, _, err := ecSuite(k.Curve.Params().Name)
		return err
	case *rsa.PublicKey:
		if k.N.BitLen() < minRSABits {
			return fmt.Errorf("%w: an RSA key of %d bits is too short to encrypt to", ErrCannotReceive, k.N.BitLen())
		}
		return nil
	default:
		return fmt.Errorf("%w (%T)", ErrCannotReceive, cert.PublicKey)
	}
}

func ecSuite(curve string) (string, hpke.KDF, error) {
	switch curve {
	case "P-256":
		return AlgP256, hpke.HKDFSHA256(), nil
	case "P-384":
		return AlgP384, hpke.HKDFSHA384(), nil
	case "P-521":
		return AlgP521, hpke.HKDFSHA512(), nil
	}
	return "", nil, fmt.Errorf("%w: curve %s is not supported", ErrCannotReceive, curve)
}

// pick returns the key whose public half is the recipient.
func pick(recipient string, keys []crypto.PrivateKey) (crypto.PrivateKey, error) {
	for _, k := range keys {
		s, ok := k.(crypto.Signer)
		if !ok {
			continue
		}
		spki, err := x509.MarshalPKIXPublicKey(s.Public())
		if err == nil && keyID(spki) == recipient {
			return k, nil
		}
	}
	return nil, ErrNotForThisInstall
}

type parsed struct {
	header       Header
	raw          []byte // header.json as sealed: the bytes that were authenticated
	key, payload []byte
}

func parse(sealed []byte) (parsed, error) {
	var p parsed
	if len(sealed) > MaxSealed {
		return p, fmt.Errorf("%w: larger than %d MB", ErrCorrupt, MaxSealed>>20)
	}
	tr := tar.NewReader(bytes.NewReader(sealed))
	for {
		th, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return p, ErrCorrupt
		}
		b, err := io.ReadAll(io.LimitReader(tr, MaxSealed))
		if err != nil {
			return p, ErrCorrupt
		}
		switch th.Name {
		case "header.json":
			p.raw = b
		case "key":
			p.key = b
		case "payload":
			p.payload = b
		default:
			return p, fmt.Errorf("%w: unexpected entry %q", ErrCorrupt, th.Name)
		}
	}
	if p.raw == nil || p.payload == nil {
		return p, ErrCorrupt
	}
	if err := json.Unmarshal(p.raw, &p.header); err != nil || p.header.Format != Format {
		return p, ErrCorrupt
	}
	return p, nil
}

// pack writes files, in name order, as a gzipped tar.
func pack(files map[string][]byte) ([]byte, []Entry, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	var entries []Entry
	for _, n := range names {
		b := files[n]
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b))}); err != nil {
			return nil, nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, nil, err
		}
		entries = append(entries, Entry{Name: n, Size: len(b), SHA256: sum(b)})
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), entries, nil
}

func unpack(plain []byte) (map[string][]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, ErrCorrupt
	}
	tr := tar.NewReader(io.LimitReader(zr, MaxContent))
	files := map[string][]byte{}
	for {
		th, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, ErrCorrupt
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, ErrCorrupt
		}
		files[th.Name] = b
	}
}

func gcmSeal(key, plain, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	_, _ = rand.Read(nonce)
	return g.Seal(nonce, nonce, plain, ad), nil
}

func gcmOpen(key, sealed, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize() {
		return nil, ErrCorrupt
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], ad)
}

func firstCert(certPEM []byte) (*x509.Certificate, error) {
	rest := certPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no certificate found in the PEM given")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

func keyID(spki []byte) string { return sum(spki) }

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
