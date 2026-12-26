package s3

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
)

func signingKeyForTest(secret, date, region, service string) []byte {
	kDate := hmacSHA256Bytes([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256Bytes(kDate, []byte(region))
	kService := hmacSHA256Bytes(kRegion, []byte(service))
	return hmacSHA256Bytes(kService, []byte("aws4_request"))
}

func chunkSignature(key []byte, amzDate, scope, prev string, data []byte) string {
	sum := sha256.Sum256(data)
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		amzDate,
		scope,
		prev,
		emptySHA256,
		hex.EncodeToString(sum[:]),
	}, "\n")
	return hex.EncodeToString(hmacSHA256Bytes(key, []byte(sts)))
}

func buildSignedStream(key []byte, amzDate, scope, seed string, chunks [][]byte) string {
	var b strings.Builder
	prev := seed
	for _, c := range chunks {
		sig := chunkSignature(key, amzDate, scope, prev, c)
		b.WriteString(intToHex(len(c)))
		b.WriteString(";chunk-signature=")
		b.WriteString(sig)
		b.WriteString("\r\n")
		b.Write(c)
		b.WriteString("\r\n")
		prev = sig
	}
	final := chunkSignature(key, amzDate, scope, prev, nil)
	b.WriteString("0;chunk-signature=")
	b.WriteString(final)
	b.WriteString("\r\n\r\n")
	return b.String()
}

func intToHex(n int) string {
	if n == 0 {
		return "0"
	}
	const digits = "0123456789abcdef"
	var out []byte
	for n > 0 {
		out = append([]byte{digits[n%16]}, out...)
		n /= 16
	}
	return string(out)
}

func TestSignedStreamingDecoder(t *testing.T) {
	key := signingKeyForTest("secret", "20261226", "us-east-1", "s3")
	amzDate := "20261226T120000Z"
	scope := "20261226/us-east-1/s3/aws4_request"
	seed := "seed-signature"
	body := buildSignedStream(key, amzDate, scope, seed, [][]byte{[]byte("hello "), []byte("world")})
	r := newAWSChunkedReader(strings.NewReader(body), chunkedConfig{
		payloadHash:       sigv4.PayloadStreamingSigned,
		signingKey:        key,
		amzDate:           amzDate,
		scope:             scope,
		previousSignature: seed,
		decodedLength:     11,
	})
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("decode signed stream: %v", err)
	}
	if string(got) != "hello world" {
		t.Fatalf("decoded = %q", got)
	}

	// Tamper with chunk data: verification must fail.
	tampered := strings.Replace(body, "hello ", "HELLO ", 1)
	r2 := newAWSChunkedReader(strings.NewReader(tampered), chunkedConfig{
		payloadHash:       sigv4.PayloadStreamingSigned,
		signingKey:        key,
		amzDate:           amzDate,
		scope:             scope,
		previousSignature: seed,
		decodedLength:     11,
	})
	if _, err := io.ReadAll(r2); err == nil {
		t.Fatal("tampered signed stream decoded without error")
	} else if e, ok := sigv4.AsError(err); !ok || e.Code != "SignatureDoesNotMatch" {
		t.Fatalf("expected SignatureDoesNotMatch, got %v", err)
	}

	// Wrong seed signature (signature chain mismatch).
	r3 := newAWSChunkedReader(strings.NewReader(body), chunkedConfig{
		payloadHash:       sigv4.PayloadStreamingSigned,
		signingKey:        key,
		amzDate:           amzDate,
		scope:             scope,
		previousSignature: "different-seed",
		decodedLength:     11,
	})
	if _, err := io.ReadAll(r3); err == nil {
		t.Fatal("wrong seed signature accepted")
	}
}

func TestUnsignedStreamingTrailers(t *testing.T) {
	data := []byte("hello trailer")
	sum := crc32.ChecksumIEEE(data)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], sum)
	crcValue := base64.StdEncoding.EncodeToString(crcBuf[:])
	body := "d\r\nhello trailer\r\n0\r\nx-amz-checksum-crc32:" + crcValue + "\r\n\r\n"

	cfg := chunkedConfig{
		payloadHash:      sigv4.PayloadStreamingUnsignedTrailer,
		decodedLength:    int64(len(data)),
		declaredTrailers: map[string]bool{"x-amz-checksum-crc32": true},
	}
	got, err := io.ReadAll(newAWSChunkedReader(strings.NewReader(body), cfg))
	if err != nil {
		t.Fatalf("decode unsigned trailer: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("decoded = %q", got)
	}

	// Corrupt trailer checksum.
	badBody := strings.Replace(body, crcValue, base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4}), 1)
	if _, err := io.ReadAll(newAWSChunkedReader(strings.NewReader(badBody), cfg)); err == nil {
		t.Fatal("bad trailer checksum accepted")
	} else if e, ok := sigv4.AsError(err); !ok || e.Code != "BadDigest" {
		t.Fatalf("expected BadDigest, got %v", err)
	}
	// Wrong decoded content length.
	cfgShort := cfg
	cfgShort.decodedLength = int64(len(data) + 1)
	if _, err := io.ReadAll(newAWSChunkedReader(strings.NewReader(body), cfgShort)); err == nil {
		t.Fatal("decoded length mismatch accepted")
	}
	// Missing declared trailer.
	bodyNoTrailer := "d\r\nhello trailer\r\n0\r\n\r\n"
	if _, err := io.ReadAll(newAWSChunkedReader(strings.NewReader(bodyNoTrailer), cfg)); err == nil {
		t.Fatal("missing declared trailer accepted")
	}
}

func TestPayloadVerifierLiteralHashAndChecksum(t *testing.T) {
	data := []byte("payload with checksum")
	sha := sha256.Sum256(data)
	parsed := &sigv4.Parsed{PayloadHash: hex.EncodeToString(sha[:])}
	headers := http.Header{}
	sum := crc32.ChecksumIEEE(data)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sum)
	headers.Set("X-Amz-Checksum-Crc32", base64.StdEncoding.EncodeToString(b[:]))

	got, err := io.ReadAll(wrapPayloadVerifier(strings.NewReader(string(data)), parsed, headers))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("verify body: got=%q err=%v", got, err)
	}
	// Wrong body fails sha256 verification.
	if _, err := io.ReadAll(wrapPayloadVerifier(strings.NewReader("different"), parsed, headers)); err == nil {
		t.Fatal("wrong payload hash accepted")
	} else {
		var se *sigv4.Error
		if !errors.As(err, &se) || se.Code != "XAmzContentSHA256Mismatch" {
			t.Fatalf("expected XAmzContentSHA256Mismatch, got %v", err)
		}
	}
	// Wrong checksum header fails.
	badHeaders := http.Header{}
	badHeaders.Set("X-Amz-Checksum-Crc32", base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 0}))
	if _, err := io.ReadAll(wrapPayloadVerifier(strings.NewReader(string(data)), &sigv4.Parsed{PayloadHash: sigv4.PayloadUnsigned}, badHeaders)); err == nil {
		t.Fatal("wrong checksum accepted")
	}
}
