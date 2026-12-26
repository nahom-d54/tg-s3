// Package security provides key generation and at-rest protection for
// credentials (S3 secret keys, Telegram session material).
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	secretBoxVersion byte = 1
	nonceSize             = 12
	hkdfInfo              = "tg-s3:secrets:v1"
)

// SecretBox encrypts small secrets with AES-256-GCM using a key derived from
// the application's secret master key.
type SecretBox struct {
	aead cipher.AEAD
}

// NewSecretBox constructs a SecretBox from a 32-byte master key.
func NewSecretBox(masterKey []byte) (*SecretBox, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("secrets master key must be 32 bytes, got %d", len(masterKey))
	}
	derived := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, masterKey, nil, []byte(hkdfInfo)), derived); err != nil {
		return nil, fmt.Errorf("derive secrets key: %w", err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SecretBox{aead: aead}, nil
}

// Encrypt seals plaintext bound to the supplied additional authenticated data.
func (s *SecretBox) Encrypt(plaintext, aad []byte) ([]byte, error) {
	if s == nil || s.aead == nil {
		return nil, errors.New("secret box is not initialized")
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	out := make([]byte, 0, 1+nonceSize+len(plaintext)+s.aead.Overhead())
	out = append(out, secretBoxVersion)
	out = append(out, nonce...)
	out = s.aead.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Decrypt opens a ciphertext previously produced by Encrypt with the same AAD.
func (s *SecretBox) Decrypt(ciphertext, aad []byte) ([]byte, error) {
	if s == nil || s.aead == nil {
		return nil, errors.New("secret box is not initialized")
	}
	if len(ciphertext) < 1+nonceSize+s.aead.Overhead() {
		return nil, errors.New("ciphertext is too short")
	}
	if ciphertext[0] != secretBoxVersion {
		return nil, fmt.Errorf("unsupported secret ciphertext version %d", ciphertext[0])
	}
	nonce := ciphertext[1 : 1+nonceSize]
	body := ciphertext[1+nonceSize:]
	plaintext, err := s.aead.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, errors.New("decrypt secret: authentication failed")
	}
	return plaintext, nil
}

// GenerateBase64Key returns a random base64-encoded 32-byte key.
func GenerateBase64Key() (string, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

const accessKeyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randomString(alphabet string, n int) (string, error) {
	out := make([]byte, n)
	// Rejection sampling avoids modulo bias.
	maxValid := byte(256 - (256 % len(alphabet)))
	buf := make([]byte, n*2)
	for i := 0; i < n; {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= maxValid {
				continue
			}
			out[i] = alphabet[int(b)%len(alphabet)]
			i++
			if i == n {
				break
			}
		}
	}
	return string(out), nil
}

// GenerateAccessKeyID creates an S3-style access key identifier (20 chars).
func GenerateAccessKeyID() (string, error) {
	random, err := randomString(accessKeyAlphabet, 16)
	if err != nil {
		return "", err
	}
	return "TGS3" + random, nil
}

// GenerateSecretAccessKey creates a high-entropy S3 secret access key.
func GenerateSecretAccessKey() (string, error) {
	raw := make([]byte, 30)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// GenerateToken creates a URL-safe random token with n bytes of entropy.
func GenerateToken(n int) (string, error) {
	if n <= 0 {
		n = 24
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
