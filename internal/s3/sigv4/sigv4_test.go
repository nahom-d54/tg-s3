package sigv4

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

func TestVerifyAWSGoSDKHeaderSignature(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	body := []byte("hello sigv4")
	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])

	req, _ := http.NewRequest(http.MethodPut, "http://localhost:9000/bucket/a%20b.txt?x=1&a=two%20words", bytes.NewReader(body))
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Amz-Meta-Custom", "  value   with  spaces ")
	req.Header.Set("Content-Length", "12")

	creds, err := credentials.NewStaticCredentialsProvider("TGS3TESTKEY00000001", "secret-key-value", "").Retrieve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := signer.SignHTTP(ctx, creds, req, payloadHash, "s3", "us-east-1", now); err != nil {
		t.Fatalf("SignHTTP: %v", err)
	}

	// Simulate server-side content-length handling where net/http exposes the
	// length via Request.ContentLength.
	req.ContentLength = int64(len(body))
	req.Header.Del("Content-Length")

	parsed, err := Parse(req, now.Add(time.Minute), "us-east-1", "s3")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if parsed.AccessKeyID != "TGS3TESTKEY00000001" || parsed.PayloadHash != payloadHash || parsed.Presigned {
		t.Fatalf("parsed = %+v", parsed)
	}
	if !parsed.Verify("secret-key-value") {
		t.Fatalf("Verify failed; canonical request:\n%s\nstring to sign:\n%s", parsed.CanonicalString, parsed.StringToSign)
	}
	if parsed.Verify("wrong-secret") {
		t.Fatal("Verify accepted wrong secret")
	}

	// Tampering with header, query, or path must invalidate the signature.
	req.Header.Set("X-Amz-Meta-Custom", "tampered")
	if _, err := Parse(req, now, "us-east-1", "s3"); err == nil {
		p, _ := Parse(req, now, "us-east-1", "s3")
		if p != nil && p.Verify("secret-key-value") {
			t.Fatal("tampered header verified")
		}
	}
}

func TestTimeSkewAndScopeValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	req, _ := http.NewRequest(http.MethodGet, "http://localhost:9000/", nil)
	empty := EmptyPayloadSHA256()
	req.Header.Set("X-Amz-Content-Sha256", empty)
	creds, _ := credentials.NewStaticCredentialsProvider("AKID", "secret", "").Retrieve(ctx)
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, empty, "s3", "us-east-1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(req, now.Add(16*time.Minute), "us-east-1", "s3"); err == nil {
		t.Fatal("expected skew error")
	}
	if _, err := Parse(req, now, "eu-west-1", "s3"); err == nil {
		t.Fatal("expected region error")
	}
	if _, err := Parse(req, now, "us-east-1", "ec2"); err == nil {
		t.Fatal("expected service error")
	}
}

func TestPresignRoundTripAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rawURL, err := Presign(PresignInput{
		Method:      http.MethodGet,
		Scheme:      "http",
		Host:        "localhost:9000",
		Path:        "/my-bucket/folder/hello world.txt",
		RawQuery:    "response-content-type=text%2Fplain",
		AccessKeyID: "TGS3KEY",
		SecretKey:   "secret",
		Region:      "us-east-1",
		Expires:     5 * time.Minute,
		Now:         now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawURL, "/my-bucket/folder/hello%20world.txt?") {
		t.Fatalf("url not path-escaped: %s", rawURL)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(req, now.Add(time.Minute), "us-east-1", "s3")
	if err != nil {
		t.Fatalf("Parse presigned: %v", err)
	}
	if !parsed.Presigned || !parsed.Verify("secret") {
		t.Fatal("presigned verify failed")
	}
	if parsed.Verify("wrong") {
		t.Fatal("presigned accepted wrong secret")
	}
	// Expired URL.
	if _, err := Parse(req, now.Add(6*time.Minute), "us-east-1", "s3"); err == nil {
		t.Fatal("expected expired presigned URL error")
	}
	// Tampered query parameter invalidates signature.
	tampered := strings.Replace(rawURL, "text%2Fplain", "text%2Fhtml", 1)
	req2, _ := http.NewRequest(http.MethodGet, tampered, nil)
	p2, err := Parse(req2, now.Add(time.Minute), "us-east-1", "s3")
	if err != nil || p2.Verify("secret") {
		t.Fatal("tampered presigned URL verified")
	}
}

func TestHasAuth(t *testing.T) {
	r, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	if HasAuth(r) {
		t.Fatal("no auth expected")
	}
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=a")
	if !HasAuth(r) {
		t.Fatal("header auth expected")
	}
	r2, _ := http.NewRequest(http.MethodGet, "http://x/?X-Amz-Algorithm=AWS4-HMAC-SHA256", nil)
	if !HasAuth(r2) {
		t.Fatal("query auth expected")
	}
}
