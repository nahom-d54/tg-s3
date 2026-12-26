package encryption

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func key(fill byte) []byte { return bytes.Repeat([]byte{fill}, 32) }

func TestNewKeyringValidation(t *testing.T) {
	if _, err := NewKeyring(Options{Enabled: true}); err == nil {
		t.Fatal("enabled keyring without key must fail")
	}
	if _, err := NewKeyring(Options{Enabled: true, Key: []byte("short")}); err == nil {
		t.Fatal("short key must fail")
	}
	if _, err := NewKeyring(Options{Enabled: true, Key: key(1), Algorithm: "ChaCha20"}); err == nil {
		t.Fatal("unsupported algorithm must fail")
	}
}

func TestEncryptedObjectRoundTrip(t *testing.T) {
	kr, err := NewKeyring(Options{Enabled: true, Key: key(1)})
	if err != nil {
		t.Fatal(err)
	}
	if !kr.Enabled() || kr.KeyID() == "" {
		t.Fatal("expected enabled keyring with key id")
	}
	oc, err := kr.NewObjectCrypto()
	if err != nil {
		t.Fatal(err)
	}
	if !oc.Meta.Enabled || oc.Meta.Algorithm != AlgorithmAES256GCM || len(oc.Meta.WrappedDEK) == 0 {
		t.Fatalf("bad metadata: %+v", oc.Meta)
	}
	plaintext := []byte("hello telegram-backed storage")
	aad := []byte("tg-s3:chunk:v1:obj-1:0")
	ct, nonce, err := oc.Seal(plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	if len(nonce) != nonceSize {
		t.Fatalf("nonce length = %d", len(nonce))
	}

	raw, err := MarshalMetadata(oc.Meta)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := UnmarshalMetadata(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Reload through a fresh keyring, simulating a service restart.
	kr2, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	oc2, err := kr2.ObjectCryptoFromMetadata(meta)
	if err != nil {
		t.Fatal(err)
	}
	got, err := oc2.Open(ct, nonce, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: %q", got)
	}
}

func TestChunkNonceIsUnique(t *testing.T) {
	kr, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	oc, _ := kr.NewObjectCrypto()
	_, n1, _ := oc.Seal([]byte("same"), []byte("aad"))
	_, n2, _ := oc.Seal([]byte("same"), []byte("aad"))
	if bytes.Equal(n1, n2) {
		t.Fatal("expected unique nonces")
	}
}

func TestTamperAndWrongAADFail(t *testing.T) {
	kr, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	oc, _ := kr.NewObjectCrypto()
	ct, nonce, _ := oc.Seal([]byte("payload"), []byte("aad-1"))
	if _, err := oc.Open(ct, nonce, []byte("aad-2")); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected auth failure for wrong AAD, got %v", err)
	}
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if _, err := oc.Open(tampered, nonce, []byte("aad-1")); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected auth failure for tampered ciphertext, got %v", err)
	}
}

func TestDisabledEncryptionStoresPlaintext(t *testing.T) {
	kr, err := NewKeyring(Options{Enabled: false, Key: key(1)})
	if err != nil {
		t.Fatal(err)
	}
	if kr.Enabled() {
		t.Fatal("expected disabled")
	}
	oc, err := kr.NewObjectCrypto()
	if err != nil {
		t.Fatal(err)
	}
	if oc.Meta.Enabled {
		t.Fatal("new object must not be encrypted when disabled")
	}
	pt := []byte("plain bytes")
	ct, nonce, err := oc.Seal(pt, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if nonce != nil || !bytes.Equal(ct, pt) {
		t.Fatal("disabled seal must return plaintext and no nonce")
	}
	got, err := oc.Open(ct, nil, []byte("aad"))
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatal("disabled open must return plaintext")
	}
	// Metadata round-trips as disabled.
	raw, _ := MarshalMetadata(oc.Meta)
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["enabled"] != false {
		t.Fatalf("expected enabled=false in metadata: %s", raw)
	}
}

func TestDisabledKeyringCanStillDecryptExistingObjects(t *testing.T) {
	krOn, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	oc, _ := krOn.NewObjectCrypto()
	ct, nonce, _ := oc.Seal([]byte("legacy encrypted"), []byte("aad"))

	krOff, _ := NewKeyring(Options{Enabled: false, Key: key(1)})
	ocOff, err := krOff.ObjectCryptoFromMetadata(oc.Meta)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ocOff.Open(ct, nonce, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "legacy encrypted" {
		t.Fatalf("got %q", got)
	}
}

func TestPreviousKeysDecryptOldObjects(t *testing.T) {
	krOld, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	ocOld, _ := krOld.NewObjectCrypto()
	ct, nonce, _ := ocOld.Seal([]byte("old"), []byte("aad"))

	krNew, err := NewKeyring(Options{Enabled: true, Key: key(2), PreviousKeys: [][]byte{key(1)}})
	if err != nil {
		t.Fatal(err)
	}
	oc, err := krNew.ObjectCryptoFromMetadata(ocOld.Meta)
	if err != nil {
		t.Fatal(err)
	}
	got, err := oc.Open(ct, nonce, []byte("aad"))
	if err != nil || string(got) != "old" {
		t.Fatalf("got %q err=%v", got, err)
	}
	// New objects use the new key id.
	ocNew, _ := krNew.NewObjectCrypto()
	if ocNew.Meta.KEKID == ocOld.Meta.KEKID {
		t.Fatal("expected new key id")
	}
}

func TestEncryptedObjectUnreadableWithoutKey(t *testing.T) {
	kr, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	oc, _ := kr.NewObjectCrypto()
	krNoKey, _ := NewKeyring(Options{Enabled: false})
	if _, err := krNoKey.ObjectCryptoFromMetadata(oc.Meta); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("expected ErrKeyUnavailable, got %v", err)
	}
}

func TestCorruptMetadataRejected(t *testing.T) {
	if _, err := UnmarshalMetadata([]byte("{bad")); !errors.Is(err, ErrCorruptMetadata) {
		t.Fatalf("expected corrupt metadata error, got %v", err)
	}
	kr, _ := NewKeyring(Options{Enabled: true, Key: key(1)})
	bad := Metadata{Version: 1, Enabled: true, Algorithm: "AES-256-GCM", KEKID: "nope", WrappedDEK: make([]byte, 40), WrapNonce: make([]byte, 12)}
	if _, err := kr.ObjectCryptoFromMetadata(bad); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("expected key unavailable, got %v", err)
	}
}
