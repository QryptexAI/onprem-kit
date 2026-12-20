package packsig

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

func testKey(t *testing.T) ([]byte, *mldsa.PublicKey) {
	t.Helper()
	seed := make([]byte, mldsa.PrivateKeySize)
	rand.Read(seed)
	pub, err := PublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed, pub
}

func TestSignVerify(t *testing.T) {
	seed, pub := testKey(t)
	_, other := testKey(t)
	pack := []byte("rules: []")
	sig, err := Sign(seed, "test/kind", pack)
	if err != nil {
		t.Fatal(err)
	}
	id, err := Verify([]*mldsa.PublicKey{other, pub}, "test/kind", pack, sig)
	if err != nil || id != KeyID(pub.Bytes()) {
		t.Fatalf("Verify = %q, %v", id, err)
	}
	for name, try := range map[string]func() error{
		"another kind": func() error { _, err := Verify([]*mldsa.PublicKey{pub}, "test/other", pack, sig); return err },
		"edited pack": func() error {
			_, err := Verify([]*mldsa.PublicKey{pub}, "test/kind", []byte("rules: [x]"), sig)
			return err
		},
		"untrusted key": func() error { _, err := Verify([]*mldsa.PublicKey{other}, "test/kind", pack, sig); return err },
		"no keys":       func() error { _, err := Verify(nil, "test/kind", pack, sig); return err },
	} {
		if err := try(); !errors.Is(err, ErrUntrusted) {
			t.Errorf("%s: err = %v, want ErrUntrusted", name, err)
		}
	}
}

func TestSignatureFile(t *testing.T) {
	sig := []byte{1, 2, 3}
	back, err := DecodeSignature(append([]byte("  "), EncodeSignature(sig)...))
	if err != nil || string(back) != string(sig) {
		t.Fatalf("round trip = %v, %v", back, err)
	}
	if _, err := DecodeSignature([]byte("not base64!")); err == nil {
		t.Error("garbage decoded")
	}
}

func TestParseKeys(t *testing.T) {
	_, pub := testKey(t)
	keys, err := ParseKeys("# comment\n\n" + base64.StdEncoding.EncodeToString(pub.Bytes()) + "\n")
	if err != nil || len(keys) != 1 {
		t.Fatalf("ParseKeys = %d keys, %v", len(keys), err)
	}
	if keys, err := ParseKeys("# nothing trusted yet\n"); err != nil || len(keys) != 0 {
		t.Errorf("empty file = %d keys, %v", len(keys), err)
	}
	if _, err := ParseKeys("bm90IGEga2V5\n"); err == nil {
		t.Error("a short key parsed")
	}
}
