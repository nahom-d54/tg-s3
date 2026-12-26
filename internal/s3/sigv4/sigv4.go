// Package sigv4 implements AWS Signature Version 4 verification and presigned
// URL generation for S3 requests (header and query authentication).
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	algorithm = "AWS4-HMAC-SHA256"

	// Payload modes recognized in x-amz-content-sha256.
	PayloadUnsigned                 = "UNSIGNED-PAYLOAD"
	PayloadStreamingSigned          = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	PayloadStreamingSignedTrailer   = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	PayloadStreamingUnsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

	maxClockSkew       = 15 * time.Minute
	maxPresignExpiry   = 7 * 24 * time.Hour
	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	timeFormat         = "20060102T150405Z"
	dateFormat         = "20060102"
)

// Error is an S3-compatible authentication error.
type Error struct {
	Code    string
	Message string
	Status  int
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// AsError extracts an *Error from err.
func AsError(err error) (*Error, bool) {
	for err != nil {
		if e, ok := err.(*Error); ok {
			return e, true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return nil, false
		}
		err = u.Unwrap()
	}
	return nil, false
}

func errAccessDenied(msg string) *Error {
	if msg == "" {
		msg = "Access Denied"
	}
	return &Error{Code: "AccessDenied", Message: msg, Status: http.StatusForbidden}
}

// Parsed holds the verified inputs required to validate a SigV4 request.
type Parsed struct {
	AccessKeyID string
	Presigned   bool

	AmzDate   string
	Scope     string
	Region    string
	Service   string
	Date      string
	Signature string

	SignedHeaders   []string
	CanonicalString string
	StringToSign    string
	SigningKey      []byte
	PayloadHash     string
	ExpiresAt       time.Time
}

// IsStreaming reports whether the body uses aws-chunked streaming payload mode.
func (p *Parsed) IsStreaming() bool {
	switch p.PayloadHash {
	case PayloadStreamingSigned, PayloadStreamingSignedTrailer, PayloadStreamingUnsignedTrailer:
		return true
	default:
		return false
	}
}

// SignedPayload reports whether streaming chunk signatures are present.
func (p *Parsed) SignedPayload() bool {
	return p.PayloadHash == PayloadStreamingSigned || p.PayloadHash == PayloadStreamingSignedTrailer
}

// HasAuth reports whether the request carries SigV4 header or query auth.
func HasAuth(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), algorithm+" ") || r.URL.Query().Get("X-Amz-Algorithm") != ""
}

// Parse validates the SigV4 structure, credential scope, and timestamps, and
// computes the string to sign. Call Verify with the access key's secret key
// before trusting the request.
func Parse(r *http.Request, now time.Time, region, service string) (*Parsed, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, algorithm+" ") {
		return parseHeaderAuth(r, authz, now, region, service)
	}
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != "" {
		return parsePresigned(r, q, now, region, service)
	}
	return nil, errAccessDenied("")
}

func parseHeaderAuth(r *http.Request, authz string, now time.Time, region, service string) (*Parsed, error) {
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(authz, algorithm+" "), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, &Error{Code: "AuthorizationHeaderMalformed", Message: "The authorization header is malformed.", Status: http.StatusBadRequest}
		}
		fields[kv[0]] = kv[1]
	}
	credStr, okCred := fields["Credential"]
	signedStr, okSigned := fields["SignedHeaders"]
	sig, okSig := fields["Signature"]
	if !okCred || !okSigned || !okSig || strings.TrimSpace(sig) == "" {
		return nil, &Error{Code: "AuthorizationHeaderMalformed", Message: "The authorization header is malformed; missing Credential, SignedHeaders, or Signature.", Status: http.StatusBadRequest}
	}
	akid, date, scopeRegion, scopeService, _, err := parseCredential(credStr)
	if err != nil {
		return nil, err
	}
	if scopeRegion != region {
		return nil, &Error{
			Code:    "AuthorizationHeaderMalformed",
			Message: fmt.Sprintf("The authorization header is malformed; the region '%s' is wrong; expecting '%s'", scopeRegion, region),
			Status:  http.StatusBadRequest,
		}
	}
	if scopeService != service {
		return nil, &Error{
			Code:    "AuthorizationHeaderMalformed",
			Message: fmt.Sprintf("The authorization header is malformed; incorrect service '%s'. This endpoint belongs to '%s'", scopeService, service),
			Status:  http.StatusBadRequest,
		}
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		if d := r.Header.Get("Date"); d != "" {
			if t, err := http.ParseTime(d); err == nil {
				amzDate = t.UTC().Format(timeFormat)
			}
		}
	}
	if amzDate == "" {
		return nil, &Error{Code: "AccessDenied", Message: "AWS authentication requires a valid Date or x-amz-date header", Status: http.StatusForbidden}
	}
	reqTime, err := time.Parse(timeFormat, amzDate)
	if err != nil {
		return nil, &Error{Code: "AuthorizationHeaderMalformed", Message: "The authorization header is malformed; invalid x-amz-date.", Status: http.StatusBadRequest}
	}
	if reqTime.UTC().Format(dateFormat) != date {
		return nil, &Error{Code: "AuthorizationHeaderMalformed", Message: "The authorization header is malformed; credential date does not match x-amz-date.", Status: http.StatusBadRequest}
	}
	skew := now.UTC().Sub(reqTime)
	if skew > maxClockSkew || skew < -maxClockSkew {
		return nil, &Error{Code: "RequestTimeTooSkewed", Message: "The difference between the request time and the current time is too large.", Status: http.StatusForbidden}
	}
	payloadHash := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if payloadHash == "" {
		return nil, &Error{Code: "InvalidRequest", Message: "Missing required header for this request: x-amz-content-sha256", Status: http.StatusBadRequest}
	}
	if err := validatePayloadHash(payloadHash); err != nil {
		return nil, err
	}
	signedHeaders, err := parseSignedHeaders(signedStr)
	if err != nil {
		return nil, err
	}
	scope := date + "/" + scopeRegion + "/" + scopeService + "/aws4_request"
	canonical, err := canonicalRequest(r, signedHeaders, payloadHash, false)
	if err != nil {
		return nil, err
	}
	sts := stringToSign(amzDate, scope, canonical)
	return &Parsed{
		AccessKeyID:     akid,
		Presigned:       false,
		AmzDate:         amzDate,
		Scope:           scope,
		Region:          scopeRegion,
		Service:         scopeService,
		Date:            date,
		Signature:       strings.ToLower(strings.TrimSpace(sig)),
		SignedHeaders:   signedHeaders,
		CanonicalString: canonical,
		StringToSign:    sts,
		PayloadHash:     payloadHash,
	}, nil
}

func parsePresigned(r *http.Request, q url.Values, now time.Time, region, service string) (*Parsed, error) {
	if q.Get("X-Amz-Algorithm") != algorithm {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: "X-Amz-Algorithm only supports AWS4-HMAC-SHA256.", Status: http.StatusBadRequest}
	}
	credStr := q.Get("X-Amz-Credential")
	amzDate := q.Get("X-Amz-Date")
	signedStr := q.Get("X-Amz-SignedHeaders")
	sig := q.Get("X-Amz-Signature")
	expiresStr := q.Get("X-Amz-Expires")
	if credStr == "" || amzDate == "" || signedStr == "" || sig == "" || expiresStr == "" {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: "Query-string authentication requires the X-Amz-Credential, X-Amz-Date, X-Amz-Expires, X-Amz-SignedHeaders, and X-Amz-Signature parameters.", Status: http.StatusBadRequest}
	}
	akid, date, scopeRegion, scopeService, _, err := parseCredential(credStr)
	if err != nil {
		return nil, err
	}
	if scopeRegion != region {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: fmt.Sprintf("Error parsing the X-Amz-Credential parameter; the region '%s' is wrong; expecting '%s'", scopeRegion, region), Status: http.StatusBadRequest}
	}
	if scopeService != service {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: "Error parsing the X-Amz-Credential parameter; incorrect service.", Status: http.StatusBadRequest}
	}
	reqTime, err := time.Parse(timeFormat, amzDate)
	if err != nil {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: "X-Amz-Date must be in ISO8601 basic format.", Status: http.StatusBadRequest}
	}
	if reqTime.UTC().Format(dateFormat) != date {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: "X-Amz-Credential date does not match X-Amz-Date.", Status: http.StatusBadRequest}
	}
	expiresSeconds, err := strconv.Atoi(expiresStr)
	if err != nil || expiresSeconds <= 0 || time.Duration(expiresSeconds)*time.Second > maxPresignExpiry {
		return nil, &Error{Code: "AuthorizationQueryParametersError", Message: "X-Amz-Expires must be between 1 and 604800 seconds.", Status: http.StatusBadRequest}
	}
	expiresAt := reqTime.Add(time.Duration(expiresSeconds) * time.Second)
	if now.UTC().After(expiresAt) {
		return nil, &Error{Code: "AccessDenied", Message: "Request has expired", Status: http.StatusForbidden}
	}
	if reqTime.After(now.UTC().Add(maxClockSkew)) {
		return nil, &Error{Code: "AccessDenied", Message: "Request is not yet valid", Status: http.StatusForbidden}
	}
	if q.Get("X-Amz-Security-Token") != "" {
		return nil, errAccessDenied("Session tokens are not supported")
	}
	payloadHash := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if payloadHash == "" {
		payloadHash = PayloadUnsigned
	}
	if err := validatePayloadHash(payloadHash); err != nil {
		return nil, err
	}
	signedHeaders, err := parseSignedHeaders(signedStr)
	if err != nil {
		return nil, err
	}
	scope := date + "/" + scopeRegion + "/" + scopeService + "/aws4_request"
	canonical, err := canonicalRequest(r, signedHeaders, payloadHash, true)
	if err != nil {
		return nil, err
	}
	sts := stringToSign(amzDate, scope, canonical)
	return &Parsed{
		AccessKeyID:     akid,
		Presigned:       true,
		AmzDate:         amzDate,
		Scope:           scope,
		Region:          scopeRegion,
		Service:         scopeService,
		Date:            date,
		Signature:       strings.ToLower(sig),
		SignedHeaders:   signedHeaders,
		CanonicalString: canonical,
		StringToSign:    sts,
		PayloadHash:     payloadHash,
		ExpiresAt:       expiresAt,
	}, nil
}

// Verify checks the request signature against the access key secret and, on
// success, derives the signing key for streaming chunk verification.
func (p *Parsed) Verify(secretAccessKey string) bool {
	signingKey := deriveSigningKey(secretAccessKey, p.Date, p.Region, p.Service)
	expected := hex.EncodeToString(hmacSHA256(signingKey, []byte(p.StringToSign)))
	if !hmac.Equal([]byte(strings.ToLower(p.Signature)), []byte(expected)) {
		return false
	}
	p.SigningKey = signingKey
	return true
}

func parseCredential(cred string) (akid, date, region, service, term string, err error) {
	parts := strings.Split(cred, "/")
	if len(parts) != 5 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", "", "", "", &Error{Code: "AuthorizationHeaderMalformed", Message: "The authorization header is malformed; the Credential is mal-formed.", Status: http.StatusBadRequest}
	}
	if parts[4] != "aws4_request" {
		return "", "", "", "", "", &Error{Code: "AuthorizationHeaderMalformed", Message: "The authorization header is malformed; incorrect terminal in Credential.", Status: http.StatusBadRequest}
	}
	return parts[0], parts[1], parts[2], parts[3], parts[4], nil
}

func parseSignedHeaders(s string) ([]string, error) {
	if s == "" {
		return nil, &Error{Code: "AuthorizationHeaderMalformed", Message: "SignedHeaders is empty.", Status: http.StatusBadRequest}
	}
	parts := strings.Split(s, ";")
	for i, h := range parts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, " \t") {
			return nil, &Error{Code: "AuthorizationHeaderMalformed", Message: "SignedHeaders is malformed.", Status: http.StatusBadRequest}
		}
		parts[i] = h
	}
	return parts, nil
}

func validatePayloadHash(hash string) error {
	switch hash {
	case PayloadUnsigned, PayloadStreamingSigned, PayloadStreamingSignedTrailer, PayloadStreamingUnsignedTrailer:
		return nil
	case "":
		return &Error{Code: "InvalidRequest", Message: "x-amz-content-sha256 is empty", Status: http.StatusBadRequest}
	}
	if len(hash) != 64 {
		return &Error{Code: "InvalidArgument", Message: "x-amz-content-sha256 must be UNSIGNED-PAYLOAD, a streaming payload literal, or a hex-encoded SHA-256 digest.", Status: http.StatusBadRequest}
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return &Error{Code: "InvalidArgument", Message: "x-amz-content-sha256 must be a hex-encoded SHA-256 digest.", Status: http.StatusBadRequest}
	}
	return nil
}

// CanonicalURI returns the canonical URI for S3 SigV4 (path is not normalized
// and is already percent-encoded; S3 signs the escaped path as sent).
func CanonicalURI(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	return p
}

func canonicalRequest(r *http.Request, signedHeaders []string, payloadHash string, excludeSignature bool) (string, error) {
	// Fix any header signed by client using content-length not present in r.Header.
	headers := make(http.Header, len(r.Header)+2)
	for k, v := range r.Header {
		headers[k] = v
	}
	if headers.Get("Content-Length") == "" && r.ContentLength >= 0 && r.Header.Get("Content-Length") != "" {
		headers.Set("Content-Length", r.Header.Get("Content-Length"))
	}
	// net/http server stores Content-Length in r.ContentLength and strips the header.
	if headers.Get("Content-Length") == "" && r.ContentLength > 0 {
		headers.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	if headers.Get("Host") == "" && r.Host != "" {
		headers.Set("Host", r.Host)
	}

	var canonicalHeaders strings.Builder
	for _, name := range signedHeaders {
		var values []string
		if name == "host" {
			values = []string{r.Host}
		} else {
			if name == "content-length" && len(headers.Values("Content-Length")) == 0 && r.ContentLength >= 0 {
				values = []string{strconv.FormatInt(r.ContentLength, 10)}
			} else {
				values = headers.Values(name)
			}
		}
		if name == "host" && len(values) == 0 {
			values = []string{r.Host}
		}
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		for i, v := range values {
			if i > 0 {
				canonicalHeaders.WriteByte(',')
			}
			canonicalHeaders.WriteString(trimAllSpaces(v))
		}
		canonicalHeaders.WriteByte('\n')
	}

	query, err := canonicalQuery(r.URL.RawQuery, excludeSignature)
	if err != nil {
		return "", &Error{Code: "InvalidRequest", Message: "Invalid query string.", Status: http.StatusBadRequest}
	}
	return strings.Join([]string{
		r.Method,
		CanonicalURI(r.URL),
		query,
		canonicalHeaders.String(),
		strings.Join(signedHeaders, ";"),
		payloadHash,
	}, "\n"), nil
}

// trimAllSpaces mirrors AWS's StripExcessSpaces + TrimSpace behavior.
func trimAllSpaces(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	prevSpace := false
	for _, r := range s {
		if r == ' ' {
			if !prevSpace {
				b.WriteByte(' ')
			}
			prevSpace = true
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func canonicalQuery(rawQuery string, excludeSignature bool) (string, error) {
	type pair struct{ k, v string }
	var pairs []pair
	if rawQuery != "" {
		for _, part := range strings.Split(rawQuery, "&") {
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			k, err := url.QueryUnescape(kv[0])
			if err != nil {
				return "", err
			}
			v := ""
			if len(kv) == 2 {
				v, err = url.QueryUnescape(kv[1])
				if err != nil {
					return "", err
				}
			}
			if excludeSignature && k == "X-Amz-Signature" {
				continue
			}
			pairs = append(pairs, pair{k: encodeQueryComponent(k), v: encodeQueryComponent(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String(), nil
}

func encodeQueryComponent(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func stringToSign(amzDate, scope, canonicalRequest string) string {
	sum := sha256.Sum256([]byte(canonicalRequest))
	return strings.Join([]string{
		algorithm,
		amzDate,
		scope,
		hex.EncodeToString(sum[:]),
	}, "\n")
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func deriveSigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

// EscapePath percent-encodes a decoded S3 path preserving '/' separators.
func EscapePath(path string) string {
	if path == "" {
		return "/"
	}
	var b strings.Builder
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(path); i++ {
		c := path[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '/' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

// PresignInput describes a presigned URL to generate.
type PresignInput struct {
	Method      string
	Scheme      string
	Host        string
	Path        string // unescaped path
	RawQuery    string // extra query parameters, if any
	AccessKeyID string
	SecretKey   string
	Region      string
	Service     string
	Expires     time.Duration
	Now         time.Time
}

// Presign generates a presigned URL using query-string SigV4 authentication.
func Presign(in PresignInput) (string, error) {
	if in.Method == "" {
		in.Method = http.MethodGet
	}
	if in.Scheme == "" {
		in.Scheme = "https"
	}
	if in.Service == "" {
		in.Service = "s3"
	}
	if in.Region == "" {
		in.Region = "us-east-1"
	}
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	} else {
		in.Now = in.Now.UTC()
	}
	if in.Expires <= 0 || in.Expires > maxPresignExpiry {
		return "", fmt.Errorf("presign expiry must be between 1 second and 7 days")
	}
	escapedPath := EscapePath(in.Path)
	if escapedPath == "" {
		escapedPath = "/"
	}
	amzDate := in.Now.Format(timeFormat)
	date := in.Now.Format(dateFormat)
	scope := date + "/" + in.Region + "/" + in.Service + "/aws4_request"

	extraPairs, err := parseRawQueryPairs(in.RawQuery)
	if err != nil {
		return "", err
	}
	pairs := map[string]string{
		"X-Amz-Algorithm":     algorithm,
		"X-Amz-Credential":    in.AccessKeyID + "/" + scope,
		"X-Amz-Date":          amzDate,
		"X-Amz-Expires":       strconv.FormatInt(int64(in.Expires/time.Second), 10),
		"X-Amz-SignedHeaders": "host",
	}
	if _, exists := extraPairs["X-Amz-Signature"]; exists {
		return "", fmt.Errorf("extra query must not contain X-Amz-Signature")
	}
	for k, v := range pairs {
		if _, exists := extraPairs[k]; !exists {
			extraPairs[k] = v
		}
	}
	// Build canonical query deterministically.
	type pair struct{ k, v string }
	var qpairs []pair
	for k, v := range extraPairs {
		qpairs = append(qpairs, pair{encodeQueryComponent(k), encodeQueryComponent(v)})
	}
	sort.Slice(qpairs, func(i, j int) bool {
		if qpairs[i].k != qpairs[j].k {
			return qpairs[i].k < qpairs[j].k
		}
		return qpairs[i].v < qpairs[j].v
	})
	var query strings.Builder
	for i, p := range qpairs {
		if i > 0 {
			query.WriteByte('&')
		}
		query.WriteString(p.k)
		query.WriteByte('=')
		query.WriteString(p.v)
	}
	canonical := strings.Join([]string{
		in.Method,
		escapedPath,
		query.String(),
		"host:" + trimAllSpaces(in.Host) + "\n",
		"host",
		PayloadUnsigned,
	}, "\n")
	sts := stringToSign(amzDate, scope, canonical)
	key := deriveSigningKey(in.SecretKey, date, in.Region, in.Service)
	sig := hex.EncodeToString(hmacSHA256(key, []byte(sts)))
	return in.Scheme + "://" + in.Host + escapedPath + "?" + query.String() + "&X-Amz-Signature=" + sig, nil
}

func parseRawQueryPairs(raw string) (map[string]string, error) {
	out := map[string]string{}
	if raw == "" {
		return out, nil
	}
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		k, err := url.QueryUnescape(kv[0])
		if err != nil {
			return nil, err
		}
		v := ""
		if len(kv) == 2 {
			v, err = url.QueryUnescape(kv[1])
			if err != nil {
				return nil, err
			}
		}
		out[k] = v
	}
	return out, nil
}

// EmptyPayloadSHA256 is the SHA-256 hex digest of an empty payload.
func EmptyPayloadSHA256() string { return emptyPayloadSHA256 }
