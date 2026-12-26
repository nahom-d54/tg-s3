// Package encryption implements optional application-level envelope encryption
// for object data before it is handed to the storage backend.
//
// Design:
//   - Optional: when disabled, new objects are stored as plaintext and marked
//     {"enabled": false}. Existing encrypted objects remain readable whenever
//     a matching KEK is configured.
//   - AES-256-GCM envelope encryption: each object (or multipart upload session)
//     gets a random 32-byte data encryption key (DEK). The DEK is wrapped with
//     an administrator-controlled key-encryption key (KEK) using AES-256-GCM.
//   - Each chunk is encrypted with the DEK and a unique random 96-bit nonce and
//     authenticated with AAD that binds it to its logical location.
package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	// FormatVersion is the current encryption metadata format version.
	FormatVersion = 1
	// AlgorithmAES256GCM is the only supported algorithm.
	AlgorithmAES256GCM = "AES-256-GCM"

	dataKeySize = 32
	nonceSize   = 12

	dekWrapInfo = "tg-s3:kek-wrap:v1"
	dekWrapAAD  = "tg-s3:dek-wrap:v1"
	kekIDInfo   = "tg-s3:kek-id:v1:"
)

var (
	// ErrKeyUnavailable means an encrypted object was encountered but no
	// matching key-encryption key is configured.
	ErrKeyUnavailable = errors.New("encryption: key-encryption key unavailable for object")
	// ErrCorruptMetadata means object/chunk encryption metadata is invalid.
	ErrCorruptMetadata = errors.New("encryption: corrupt encryption metadata")
	// ErrAuthFailed means chunk authentication failed (tampered or wrong key/AAD).
	ErrAuthFailed = errors.New("encryption: chunk authentication failed")
)

// Metadata is the non-secret encryption metadata persisted with an object or
// multipart upload session.
type Metadata struct {
	Version    int    `json:"version"`
	Enabled    bool   `json:"enabled"`
	Algorithm  string `json:"algorithm,omitempty"`
	KEKID      string `json:"kek_id,omitempty"`
	WrappedDEK []byte `json:"wrapped_dek,omitempty"`
	WrapNonce  []byte `json:"wrap_nonce,omitempty"`
}

// DisabledMetadata returns metadata representing unencrypted storage.
func DisabledMetadata() Metadata {
	return Metadata{Version: FormatVersion, Enabled: false}
}

type kek struct {
	id   string
	aead cipher.AEAD
}

// Keyring holds the configured KEK(s) and the desired encryption mode for new
// objects.
type Keyring struct {
	enabled   bool
	algorithm string
	current   *kek
	byID      map[string]*kek
}

// Options configures NewKeyring.
type Options struct {
	// Enabled controls whether new objects are encrypted.
	Enabled bool
	// Algorithm must be AES-256-GCM (empty defaults to AES-256-GCM).
	Algorithm string
	// Key is the current base64-decoded 32-byte KEK. Required when Enabled.
	Key []byte
	// PreviousKeys are older KEKs kept only for decrypting existing data.
	PreviousKeys [][]byte
}

// NewKeyring validates keys and constructs a Keyring.
func NewKeyring(opts Options) (*Keyring, error) {
	alg := opts.Algorithm
	if alg == "" {
		alg = AlgorithmAES256GCM
	}
	if alg != AlgorithmAES256GCM {
		return nil, fmt.Errorf("unsupported encryption algorithm %q", opts.Algorithm)
	}
	if opts.Enabled && len(opts.Key) != 32 {
		return nil, errors.New("encryption enabled but key is not 32 bytes")
	}
	if len(opts.Key) > 0 && len(opts.Key) != 32 {
		return nil, fmt.Errorf("key must be 32 bytes, got %d", len(opts.Key))
	}

	kr := &Keyring{
		enabled:   opts.Enabled,
		algorithm: alg,
		byID:      map[string]*kek{},
	}
	if len(opts.Key) == 32 {
		k, err := newKEK(opts.Key)
		if err != nil {
			return nil, err
		}
		kr.current = k
		kr.byID[k.id] = k
	}
	for i, prev := range opts.PreviousKeys {
		if len(prev) != 32 {
			return nil, fmt.Errorf("previous key %d must be 32 bytes", i)
		}
		k, err := newKEK(prev)
		if err != nil {
			return nil, err
		}
		if _, exists := kr.byID[k.id]; !exists {
			kr.byID[k.id] = k
		}
	}
	return kr, nil
}

func newKEK(raw []byte) (*kek, error) {
	idHash := sha256.New()
	idHash.Write([]byte(kekIDInfo))
	idHash.Write(raw)
	id := hex.EncodeToString(idHash.Sum(nil)[:8])

	// Domain-separate the wrapping key from the raw master key using HKDF-SHA256.
	wrapKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, raw, nil, []byte(dekWrapInfo)), wrapKey); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &kek{id: id, aead: aead}, nil
}

// Enabled reports whether new objects will be encrypted.
func (k *Keyring) Enabled() bool {
	return k != nil && k.enabled
}

// Algorithm returns the configured encryption algorithm.
func (k *Keyring) Algorithm() string {
	if k == nil {
		return AlgorithmAES256GCM
	}
	return k.algorithm
}

// KeyID returns the identifier of the current KEK, or "" if none is loaded.
func (k *Keyring) KeyID() string {
	if k == nil || k.current == nil {
		return ""
	}
	return k.current.id
}

// HasKey reports whether any KEK is loaded.
func (k *Keyring) HasKey() bool {
	return k != nil && len(k.byID) > 0
}

// ObjectCrypto encrypts/decrypts chunks belonging to a single object or
// multipart session.
type ObjectCrypto struct {
	Meta Metadata
	dek  []byte
	aead cipher.AEAD
}

// NewObjectCrypto creates encryption material for a new object. When storage
// encryption is disabled it returns a plaintext configuration with metadata
// recording that the object is unencrypted.
func (k *Keyring) NewObjectCrypto() (*ObjectCrypto, error) {
	if k == nil || !k.enabled {
		return &ObjectCrypto{Meta: DisabledMetadata()}, nil
	}
	if k.current == nil {
		return nil, ErrKeyUnavailable
	}
	dek := make([]byte, dataKeySize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate data key: %w", err)
	}
	wrapNonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, wrapNonce); err != nil {
		return nil, fmt.Errorf("generate wrap nonce: %w", err)
	}
	wrapped := k.current.aead.Seal(nil, wrapNonce, dek, []byte(dekWrapAAD))
	oc, err := newObjectCryptoFromDEK(dek, Metadata{
		Version:    FormatVersion,
		Enabled:    true,
		Algorithm:  AlgorithmAES256GCM,
		KEKID:      k.current.id,
		WrappedDEK: wrapped,
		WrapNonce:  wrapNonce,
	})
	if err != nil {
		return nil, err
	}
	return oc, nil
}

// ObjectCryptoFromMetadata unwraps the DEK described by meta. If meta records
// that encryption is disabled, plaintext crypto is returned. If meta requires
// encryption but the matching key is not available, ErrKeyUnavailable is
// returned so operators get an explicit error rather than corrupt data.
func (k *Keyring) ObjectCryptoFromMetadata(meta Metadata) (*ObjectCrypto, error) {
	if meta.Version == 0 && !meta.Enabled {
		return &ObjectCrypto{Meta: DisabledMetadata()}, nil
	}
	if meta.Version != FormatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrCorruptMetadata, meta.Version)
	}
	if !meta.Enabled {
		return &ObjectCrypto{Meta: meta}, nil
	}
	if meta.Algorithm != AlgorithmAES256GCM {
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrCorruptMetadata, meta.Algorithm)
	}
	if k == nil {
		return nil, ErrKeyUnavailable
	}
	key, ok := k.byID[meta.KEKID]
	if !ok {
		return nil, fmt.Errorf("%w: kek_id %s not configured", ErrKeyUnavailable, meta.KEKID)
	}
	if len(meta.WrapNonce) != nonceSize {
		return nil, fmt.Errorf("%w: invalid wrap nonce", ErrCorruptMetadata)
	}
	if len(meta.WrappedDEK) < dataKeySize {
		return nil, fmt.Errorf("%w: invalid wrapped data key", ErrCorruptMetadata)
	}
	dek, err := key.aead.Open(nil, meta.WrapNonce, meta.WrappedDEK, []byte(dekWrapAAD))
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap data key", ErrCorruptMetadata)
	}
	return newObjectCryptoFromDEK(dek, meta)
}

func newObjectCryptoFromDEK(dek []byte, meta Metadata) (*ObjectCrypto, error) {
	if len(dek) != dataKeySize {
		return nil, ErrCorruptMetadata
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &ObjectCrypto{Meta: meta, dek: append([]byte(nil), dek...), aead: aead}, nil
}

// Encrypted reports whether chunks for this object are encrypted.
func (c *ObjectCrypto) Encrypted() bool {
	return c.Meta.Enabled
}

// Seal encrypts a chunk plaintext with a fresh random nonce and the given AAD.
// For unencrypted objects it returns the plaintext unchanged and a nil nonce.
func (c *ObjectCrypto) Seal(plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	if !c.Meta.Enabled {
		return plaintext, nil, nil
	}
	if c.aead == nil {
		return nil, nil, errors.New("encryption: object crypto has no cipher")
	}
	nonce = make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate chunk nonce: %w", err)
	}
	ciphertext = c.aead.Seal(make([]byte, 0, len(plaintext)+c.aead.Overhead()), nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// Open decrypts a chunk and verifies its GCM authentication tag.
func (c *ObjectCrypto) Open(ciphertext, nonce, aad []byte) ([]byte, error) {
	if !c.Meta.Enabled {
		return ciphertext, nil
	}
	if c.aead == nil {
		return nil, errors.New("encryption: object crypto has no cipher")
	}
	if len(nonce) != nonceSize {
		return nil, ErrAuthFailed
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plaintext, nil
}

// MarshalMetadata encodes metadata for JSONB storage.
func MarshalMetadata(meta Metadata) ([]byte, error) {
	if meta.Version == 0 {
		meta.Version = FormatVersion
	}
	return json.Marshal(meta)
}

// UnmarshalMetadata decodes metadata from JSONB storage. Empty input yields
// disabled metadata.
func UnmarshalMetadata(raw []byte) (Metadata, error) {
	if len(raw) == 0 {
		return DisabledMetadata(), nil
	}
	var meta Metadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return Metadata{}, fmt.Errorf("%w: %v", ErrCorruptMetadata, err)
	}
	if meta.Version == 0 {
		meta.Version = FormatVersion
	}
	return meta, nil
}
