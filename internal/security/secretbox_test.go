package security

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func testMasterKey(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, 32)
}

func TestSecretBoxRoundTrip(t *testing.T) {
	box, err := NewSecretBox(testMasterKey(1))
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("super-secret-s3-key-material")
	aad := []byte("access-key:AKIAEXAMPLE")
	ct, err := box.Encrypt(secret, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, secret) {
		t.Fatal("ciphertext contains plaintext")
	}
	pt, err := box.Decrypt(ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, secret) {
		t.Fatalf("plaintext mismatch: %q", pt)
	}
}

func TestSecretBoxRejectsTamperingAndWrongAAD(t *testing.T) {
	box, err := NewSecretBox(testMasterKey(1))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := box.Encrypt([]byte("value"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Decrypt(ct, []byte("other")); err == nil {
		t.Fatal("expected AAD mismatch error")
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := box.Decrypt(tampered, []byte("aad")); err == nil {
		t.Fatal("expected tamper error")
	}
	otherBox, _ := NewSecretBox(testMasterKey(2))
	if _, err := otherBox.Decrypt(ct, []byte("aad")); err == nil {
		t.Fatal("expected wrong-key error")
	}
}

func TestSecretBoxRandomNonce(t *testing.T) {
	box, _ := NewSecretBox(testMasterKey(3))
	a, _ := box.Encrypt([]byte("same"), []byte("aad"))
	b, _ := box.Encrypt([]byte("same"), []byte("aad"))
	if bytes.Equal(a, b) {
		t.Fatal("expected unique nonces")
	}
}

func TestKeyGeneration(t *testing.T) {
	key, err := GenerateBase64Key()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		t.Fatalf("bad generated key: %v len=%d", err, len(raw))
	}
	akid, err := GenerateAccessKeyID()
	if err != nil {
		t.Fatal(err)
	}
	if len(akid) != 20 || !strings.HasPrefix(akid, "TGS3") {
		t.Fatalf("unexpected access key id %q", akid)
	}
	secret, err := GenerateSecretAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) < 32 {
		t.Fatalf("secret too short: %d", len(secret))
	}
}
