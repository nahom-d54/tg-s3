package s3

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"strings"

	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
)

type payloadVerifier struct {
	r       io.Reader
	parsed  *sigv4.Parsed
	sha     hash.Hash
	wantSHA string
	done    bool
	err     error

	checksumHashers map[string]checksumChecker
	checksumWant    map[string]string
}

type checksumChecker struct {
	h   hash.Hash
	sum func() string
}

func newChecksumChecker(name string) (checksumChecker, bool) {
	switch strings.ToLower(name) {
	case "x-amz-checksum-crc32":
		h := crc32.NewIEEE()
		return checksumChecker{h: h, sum: func() string {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], h.Sum32())
			return base64.StdEncoding.EncodeToString(b[:])
		}}, true
	case "x-amz-checksum-crc32c":
		h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		return checksumChecker{h: h, sum: func() string {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], h.Sum32())
			return base64.StdEncoding.EncodeToString(b[:])
		}}, true
	case "x-amz-checksum-sha1":
		h := sha1.New()
		return checksumChecker{h: h, sum: func() string {
			return base64.StdEncoding.EncodeToString(h.Sum(nil))
		}}, true
	case "x-amz-checksum-sha256":
		h := sha256.New()
		return checksumChecker{h: h, sum: func() string {
			return base64.StdEncoding.EncodeToString(h.Sum(nil))
		}}, true
	}
	return checksumChecker{}, false
}

// wrapPayloadVerifier wraps r so the decoded request body is verified against
// SigV4 payload hashes, streaming chunk signatures, and checksum headers.
func wrapPayloadVerifier(r io.Reader, parsed *sigv4.Parsed, headers http.Header) io.Reader {
	if parsed.IsStreaming() {
		decodedLength := int64(-1)
		if v := headers.Get("X-Amz-Decoded-Content-Length"); v != "" {
			if n, err := parseNonNegativeInt(v); err == nil {
				decodedLength = n
			}
		}
		declared := map[string]bool{}
		for _, t := range strings.Split(headers.Get("X-Amz-Trailer"), ",") {
			t = strings.ToLower(strings.TrimSpace(t))
			if t != "" {
				declared[t] = true
			}
		}
		if len(declared) == 0 {
			for _, h := range []string{"X-Amz-Checksum-Crc32", "X-Amz-Checksum-Crc32c", "X-Amz-Checksum-Sha1", "X-Amz-Checksum-Sha256"} {
				if headers.Get(h) != "" {
					// Header checksum in streaming mode is unusual; we handle trailer only.
				}
			}
		}
		return newAWSChunkedReader(r, chunkedConfig{
			payloadHash:       parsed.PayloadHash,
			signingKey:        parsed.SigningKey,
			amzDate:           parsed.AmzDate,
			scope:             parsed.Scope,
			previousSignature: parsed.Signature,
			decodedLength:     decodedLength,
			declaredTrailers:  declared,
		})
	}
	v := &payloadVerifier{r: r, parsed: parsed, checksumHashers: map[string]checksumChecker{}, checksumWant: map[string]string{}}
	if parsed.PayloadHash != sigv4.PayloadUnsigned {
		v.sha = sha256.New()
		v.wantSHA = strings.ToLower(parsed.PayloadHash)
	}
	for _, name := range []string{"X-Amz-Checksum-Crc32", "X-Amz-Checksum-Crc32c", "X-Amz-Checksum-Sha1", "X-Amz-Checksum-Sha256"} {
		if val := headers.Get(name); val != "" {
			lower := strings.ToLower(name)
			if checker, ok := newChecksumChecker(lower); ok {
				v.checksumHashers[lower] = checker
				v.checksumWant[lower] = strings.TrimSpace(val)
			}
		}
	}
	return v
}

func parseNonNegativeInt(s string) (int64, error) {
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, io.ErrUnexpectedEOF
		}
		n = n*10 + int64(s[i]-'0')
		if n < 0 {
			return 0, io.ErrUnexpectedEOF
		}
	}
	return n, nil
}

func (v *payloadVerifier) Read(p []byte) (int, error) {
	if v.err != nil {
		return 0, v.err
	}
	if v.done {
		return 0, io.EOF
	}
	n, err := v.r.Read(p)
	if n > 0 {
		if v.sha != nil {
			_, _ = v.sha.Write(p[:n])
		}
		for _, c := range v.checksumHashers {
			_, _ = c.h.Write(p[:n])
		}
	}
	if err == io.EOF {
		if verr := v.verify(); verr != nil {
			v.err = verr
			return n, verr
		}
		v.done = true
		return n, io.EOF
	}
	if err != nil {
		v.err = err
		return n, err
	}
	return n, nil
}

func (v *payloadVerifier) verify() error {
	if v.sha != nil {
		got := hex.EncodeToString(v.sha.Sum(nil))
		if got != v.wantSHA {
			return &sigv4.Error{
				Code:    "XAmzContentSHA256Mismatch",
				Message: "The provided 'x-amz-content-sha256' header does not match what was computed.",
				Status:  http.StatusBadRequest,
			}
		}
	}
	for name, want := range v.checksumWant {
		checker := v.checksumHashers[name]
		if got := checker.sum(); got != want {
			return &sigv4.Error{
				Code:    "BadDigest",
				Message: "The " + name + " you specified did not match what we received.",
				Status:  http.StatusBadRequest,
			}
		}
	}
	return nil
}
