package packseal

import (
	"archive/tar"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"
)

func certFor(t *testing.T, cn string, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		DNSNames: []string{cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func packs() map[string][]byte {
	return map[string][]byte{
		"devicepack.json":     bytes.Repeat([]byte(`{"oid":"1.3.6.1.4.1.9.1.1","vendor":"Cisco"},`), 5000),
		"devicepack.json.sig": []byte("c2lnbmF0dXJl"),
		"pqcpack.json":        []byte(`{"manifest":{"version":"2026.09.1"}}`),
		"pqcpack.json.sig":    []byte("c2ln"),
	}
}

func must[K crypto.Signer](k K, err error) crypto.Signer {
	if err != nil {
		panic(err)
	}
	return k
}

// Every key type a TLS certificate can carry that can be encrypted to: sealed to
// the certificate, opened with its key, the same files come out.
func TestRoundTrip(t *testing.T) {
	cases := []struct {
		name, alg string
		key       crypto.Signer
	}{
		{"P-256", AlgP256, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))},
		{"P-384", AlgP384, must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))},
		{"P-521", AlgP521, must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))},
		{"RSA-2048", AlgRSA, must(rsa.GenerateKey(rand.Reader, 2048))},
		{"RSA-3072", AlgRSA, must(rsa.GenerateKey(rand.Reader, 3072))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cert := certFor(t, "camp.acme.com", c.key)
			if err := CanReceive(cert); err != nil {
				t.Fatalf("CanReceive: %v", err)
			}
			in := packs()
			sealed, err := Seal(in, cert, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(sealed, []byte("Cisco")) {
				t.Fatal("the sealed file contains the plaintext")
			}
			h, err := Inspect(sealed)
			if err != nil || h.Alg != c.alg || h.Subject != "camp.acme.com" || len(h.Files) != 4 {
				t.Fatalf("header: %+v %v", h, err)
			}
			out, h2, err := Open(sealed, c.key)
			if err != nil {
				t.Fatal(err)
			}
			if h2.Recipient != h.Recipient || len(out) != len(in) {
				t.Fatalf("opened %d files, header %+v", len(out), h2)
			}
			for n, b := range in {
				if !bytes.Equal(out[n], b) {
					t.Errorf("%s changed in the round trip", n)
				}
			}
			t.Logf("%s: %d bytes of packs sealed into %d", c.name, len(in["devicepack.json"])+100, len(sealed))
		})
	}
}

// A key that can only sign, or is too short, is refused up front, with the
// reason a sysadmin screen can show.
func TestCannotReceive(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	short := must(rsa.GenerateKey(rand.Reader, 1024))
	for name, key := range map[string]crypto.Signer{"Ed25519": edKey, "RSA-1024": short} {
		cert := certFor(t, "camp.acme.com", key)
		if err := CanReceive(cert); !errors.Is(err, ErrCannotReceive) {
			t.Errorf("%s CanReceive: %v", name, err)
		}
		if _, err := Seal(packs(), cert, time.Now()); !errors.Is(err, ErrCannotReceive) {
			t.Errorf("%s Seal: %v", name, err)
		}
	}
	if _, err := Seal(packs(), []byte("not a certificate"), time.Now()); err == nil {
		t.Error("sealed to garbage")
	}
}

// Another installation's key does not open it. The installation's previous key
// is tried too, so a pack sealed just before a renewal still opens; and a
// certificate renewed on the SAME key opens it with no help at all.
func TestWhoCanOpen(t *testing.T) {
	ours := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	theirs := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	rsaKey := must(rsa.GenerateKey(rand.Reader, 2048))
	sealed, _ := Seal(packs(), certFor(t, "camp.acme.com", ours), time.Now())

	if _, _, err := Open(sealed, theirs); !errors.Is(err, ErrNotForThisInstall) {
		t.Errorf("another install's key: %v", err)
	}
	if _, _, err := Open(sealed); !errors.Is(err, ErrNotForThisInstall) {
		t.Errorf("no key: %v", err)
	}
	// The certificate was renewed with a new key: current key first, previous second.
	if _, _, err := Open(sealed, theirs, rsaKey, ours); err != nil {
		t.Errorf("with the previous key among those given: %v", err)
	}
	// Renewed on the same key: a new certificate, the same SubjectPublicKeyInfo.
	renewed := certFor(t, "camp.acme.com", ours)
	h1, _ := Inspect(sealed)
	s2, _ := Seal(packs(), renewed, time.Now())
	h2, _ := Inspect(s2)
	if h1.Recipient != h2.Recipient {
		t.Error("a renewal on the same key changed the recipient")
	}
}

// Changing any part of a sealed file makes it unopenable; never a partial or
// altered result.
func TestTamper(t *testing.T) {
	for name, key := range map[string]crypto.Signer{
		"EC":  must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)),
		"RSA": must(rsa.GenerateKey(rand.Reader, 2048)),
	} {
		sealed, _ := Seal(packs(), certFor(t, "camp.acme.com", key), time.Now())
		entries := untar(t, sealed)

		// The header says what is inside; a changed file list or subject is refused.
		hdr := bytes.Replace(entries["header.json"], []byte("camp.acme.com"), []byte("camp.evil.com"), 1)
		if _, _, err := Open(retar(t, entries, "header.json", hdr), key); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: a changed header opened: %v", name, err)
		}
		p := append([]byte{}, entries["payload"]...)
		p[len(p)/2] ^= 1
		if _, _, err := Open(retar(t, entries, "payload", p), key); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: a changed payload opened: %v", name, err)
		}
		if k, ok := entries["key"]; ok {
			k = append([]byte{}, k...)
			k[0] ^= 1
			if _, _, err := Open(retar(t, entries, "key", k), key); !errors.Is(err, ErrCorrupt) {
				t.Errorf("%s: a changed wrapped key opened: %v", name, err)
			}
		}
	}
	if _, _, err := Open([]byte("garbage"), must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))); !errors.Is(err, ErrCorrupt) {
		t.Errorf("garbage: %v", err)
	}
}

func untar(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name], _ = io.ReadAll(tr)
	}
}

func retar(t *testing.T, entries map[string][]byte, name string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range []string{"header.json", "key", "payload"} {
		v, ok := entries[n]
		if !ok {
			continue
		}
		if n == name {
			v = b
		}
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(v))})
		_, _ = tw.Write(v)
	}
	_ = tw.Close()
	return buf.Bytes()
}
