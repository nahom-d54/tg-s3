package s3

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
)

const (
	emptySHA256  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	maxLineBytes = 16 * 1024
)

type chunkedConfig struct {
	payloadHash       string
	signingKey        []byte
	amzDate           string
	scope             string
	previousSignature string
	decodedLength     int64
	declaredTrailers  map[string]bool
}

type trailerHashers struct {
	crc32  hash.Hash32
	crc32c hash.Hash32
	sha1   hash.Hash
	sha256 hash.Hash
}

func newTrailerHashers(declared map[string]bool) *trailerHashers {
	th := &trailerHashers{}
	for name := range declared {
		switch strings.ToLower(name) {
		case "x-amz-checksum-crc32":
			th.crc32 = crc32.NewIEEE()
		case "x-amz-checksum-crc32c":
			th.crc32c = crc32.New(crc32.MakeTable(crc32.Castagnoli))
		case "x-amz-checksum-sha1":
			th.sha1 = sha1.New()
		case "x-amz-checksum-sha256":
			th.sha256 = sha256.New()
		}
	}
	return th
}

func (t *trailerHashers) Write(p []byte) {
	if t.crc32 != nil {
		_, _ = t.crc32.Write(p)
	}
	if t.crc32c != nil {
		_, _ = t.crc32c.Write(p)
	}
	if t.sha1 != nil {
		_, _ = t.sha1.Write(p)
	}
	if t.sha256 != nil {
		_, _ = t.sha256.Write(p)
	}
}

// awsChunkedReader decodes aws-chunked request bodies, verifies streaming chunk
// signatures when the payload mode is signed, validates trailing checksum
// headers, and enforces x-amz-decoded-content-length.
type awsChunkedReader struct {
	br     *bufio.Reader
	cfg    chunkedConfig
	signed bool
	prev   string

	remaining int64
	chunkHash hash.Hash
	chunkSig  string
	total     int64
	trailers  *trailerHashers
	finished  bool
	lastErr   error
}

func newAWSChunkedReader(r io.Reader, cfg chunkedConfig) *awsChunkedReader {
	signed := cfg.payloadHash == sigv4.PayloadStreamingSigned || cfg.payloadHash == sigv4.PayloadStreamingSignedTrailer
	return &awsChunkedReader{
		br:       bufio.NewReaderSize(r, 64*1024),
		cfg:      cfg,
		signed:   signed,
		prev:     cfg.previousSignature,
		trailers: newTrailerHashers(cfg.declaredTrailers),
	}
}

func (r *awsChunkedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.lastErr != nil {
		return 0, r.lastErr
	}
	if r.finished {
		return 0, io.EOF
	}
	if r.remaining == 0 {
		if err := r.nextChunk(); err != nil {
			if err == io.EOF {
				r.finished = true
				return 0, io.EOF
			}
			r.lastErr = err
			return 0, err
		}
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	read, err := r.br.Read(p[:n])
	if read > 0 {
		r.remaining -= int64(read)
		r.total += int64(read)
		if r.signed && r.chunkHash != nil {
			_, _ = r.chunkHash.Write(p[:read])
		}
		r.trailers.Write(p[:read])
		if r.remaining == 0 {
			if cerr := r.finishChunk(); cerr != nil {
				r.lastErr = cerr
				return read, cerr
			}
		}
		return read, nil
	}
	if err != nil {
		if err == io.EOF {
			return 0, &sigv4.Error{Code: "IncompleteBody", Message: "The request body terminated unexpectedly.", Status: http.StatusBadRequest}
		}
		r.lastErr = err
		return 0, err
	}
	return 0, nil
}

func (r *awsChunkedReader) readLine() (string, error) {
	var buf []byte
	for {
		line, err := r.br.ReadSlice('\n')
		buf = append(buf, line...)
		if len(buf) > maxLineBytes {
			return "", &sigv4.Error{Code: "InvalidRequest", Message: "Chunk header line is too long.", Status: http.StatusBadRequest}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(buf) == 0 {
				return "", io.EOF
			}
			if err == io.EOF {
				return "", &sigv4.Error{Code: "IncompleteBody", Message: "The request body terminated unexpectedly.", Status: http.StatusBadRequest}
			}
			return "", err
		}
		break
	}
	if !bytes.HasSuffix(buf, []byte("\r\n")) {
		return "", &sigv4.Error{Code: "InvalidRequest", Message: "Malformed aws-chunked encoding.", Status: http.StatusBadRequest}
	}
	return string(buf[:len(buf)-2]), nil
}

func (r *awsChunkedReader) nextChunk() error {
	line, err := r.readLine()
	if err != nil {
		return err
	}
	if line == "" {
		return &sigv4.Error{Code: "InvalidRequest", Message: "Malformed aws-chunked chunk header.", Status: http.StatusBadRequest}
	}
	sizePart := line
	extPart := ""
	if idx := strings.IndexByte(line, ';'); idx >= 0 {
		sizePart = line[:idx]
		extPart = line[idx+1:]
	}
	size, err := strconv.ParseInt(strings.TrimSpace(sizePart), 16, 64)
	if err != nil || size < 0 {
		return &sigv4.Error{Code: "InvalidRequest", Message: "Malformed aws-chunked chunk size.", Status: http.StatusBadRequest}
	}
	sig := ""
	for _, ext := range strings.Split(extPart, ";") {
		ext = strings.TrimSpace(ext)
		if strings.HasPrefix(ext, "chunk-signature=") {
			sig = strings.TrimPrefix(ext, "chunk-signature=")
		}
	}
	if size == 0 {
		return r.finishBody(sig)
	}
	if r.signed && sig == "" {
		return &sigv4.Error{Code: "InvalidRequest", Message: "Missing chunk-signature in aws-chunked body.", Status: http.StatusBadRequest}
	}
	r.remaining = size
	r.chunkSig = sig
	if r.signed {
		r.chunkHash = sha256.New()
	}
	return nil
}

func (r *awsChunkedReader) finishChunk() error {
	crlf := make([]byte, 2)
	if _, err := io.ReadFull(r.br, crlf); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
		return &sigv4.Error{Code: "InvalidRequest", Message: "Malformed aws-chunked chunk terminator.", Status: http.StatusBadRequest}
	}
	if r.signed {
		if err := r.verifyChunkSignature(r.chunkSig, r.chunkHash.Sum(nil)); err != nil {
			return err
		}
	}
	return nil
}

func (r *awsChunkedReader) verifyChunkSignature(provided string, chunkDataHash []byte) error {
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		r.cfg.amzDate,
		r.cfg.scope,
		r.prev,
		emptySHA256,
		hex.EncodeToString(chunkDataHash),
	}, "\n")
	expected := hex.EncodeToString(hmacSHA256Bytes(r.cfg.signingKey, []byte(sts)))
	if !hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(provided))), []byte(expected)) {
		return &sigv4.Error{Code: "SignatureDoesNotMatch", Message: "The request signature we calculated does not match the signature you provided. Check your AWS secret access key and signing method.", Status: http.StatusForbidden}
	}
	r.prev = expected
	return nil
}

func (r *awsChunkedReader) finishBody(zeroChunkSig string) error {
	if r.signed {
		if zeroChunkSig == "" {
			return &sigv4.Error{Code: "InvalidRequest", Message: "Missing final chunk-signature in aws-chunked body.", Status: http.StatusBadRequest}
		}
		empty := sha256.Sum256(nil)
		if err := r.verifyChunkSignature(zeroChunkSig, empty[:]); err != nil {
			return err
		}
	}
	trailers := map[string]string{}
	for {
		line, err := r.readLine()
		if err == io.EOF {
			// Some clients omit the final CRLF; treat as end of trailers.
			break
		}
		if err != nil {
			return err
		}
		if line == "" {
			break
		}
		kv := strings.SplitN(line, ":", 2)
		if len(kv) != 2 {
			return &sigv4.Error{Code: "InvalidRequest", Message: "Malformed aws-chunked trailer header.", Status: http.StatusBadRequest}
		}
		name := strings.ToLower(strings.TrimSpace(kv[0]))
		value := strings.TrimSpace(kv[1])
		trailers[name] = value
	}

	for name := range r.cfg.declaredTrailers {
		if _, ok := trailers[name]; !ok {
			return &sigv4.Error{Code: "InvalidRequest", Message: "Missing declared trailer " + name + ".", Status: http.StatusBadRequest}
		}
	}
	if err := r.verifyTrailers(trailers); err != nil {
		return err
	}
	if r.cfg.payloadHash == sigv4.PayloadStreamingSignedTrailer {
		if sig, ok := trailers["x-amz-trailer-signature"]; ok {
			if err := r.verifyTrailerSignature(trailers, sig); err != nil {
				return err
			}
		}
	}
	if r.cfg.decodedLength >= 0 && r.total != r.cfg.decodedLength {
		return &sigv4.Error{Code: "IncompleteBody", Message: "The decoded content length does not match x-amz-decoded-content-length.", Status: http.StatusBadRequest}
	}
	r.finished = true
	return io.EOF
}

func (r *awsChunkedReader) verifyTrailers(trailers map[string]string) error {
	for name, value := range trailers {
		if !strings.HasPrefix(name, "x-amz-checksum-") {
			continue
		}
		var actual string
		switch name {
		case "x-amz-checksum-crc32":
			if r.trailers.crc32 == nil {
				continue
			}
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], r.trailers.crc32.Sum32())
			actual = base64.StdEncoding.EncodeToString(buf[:])
		case "x-amz-checksum-crc32c":
			if r.trailers.crc32c == nil {
				continue
			}
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], r.trailers.crc32c.Sum32())
			actual = base64.StdEncoding.EncodeToString(buf[:])
		case "x-amz-checksum-sha1":
			if r.trailers.sha1 == nil {
				continue
			}
			actual = base64.StdEncoding.EncodeToString(r.trailers.sha1.Sum(nil))
		case "x-amz-checksum-sha256":
			if r.trailers.sha256 == nil {
				continue
			}
			actual = base64.StdEncoding.EncodeToString(r.trailers.sha256.Sum(nil))
		default:
			continue
		}
		if !hmac.Equal([]byte(actual), []byte(value)) {
			return &sigv4.Error{Code: "BadDigest", Message: "The " + name + " you specified did not match what we received.", Status: http.StatusBadRequest}
		}
	}
	return nil
}

func (r *awsChunkedReader) verifyTrailerSignature(trailers map[string]string, provided string) error {
	names := make([]string, 0, len(trailers))
	for name := range trailers {
		if name == "x-amz-trailer-signature" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name)
		canonical.WriteByte(':')
		canonical.WriteString(strings.TrimSpace(trailers[name]))
		canonical.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256-TRAILER",
		r.cfg.amzDate,
		r.cfg.scope,
		r.prev,
		hex.EncodeToString(sum[:]),
	}, "\n")
	expected := hex.EncodeToString(hmacSHA256Bytes(r.cfg.signingKey, []byte(sts)))
	if !hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(provided))), []byte(expected)) {
		return &sigv4.Error{Code: "SignatureDoesNotMatch", Message: "The trailer signature does not match.", Status: http.StatusForbidden}
	}
	return nil
}

func hmacSHA256Bytes(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}
