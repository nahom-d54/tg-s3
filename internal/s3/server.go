package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/auth"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

const xmlHeader = xml.Header

func xmlMarshal(v any) ([]byte, error) { return xml.Marshal(v) }

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeyPrincipal
	ctxKeyAuth
)

func requestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(ctxKeyRequestID).(string)
	return id
}

func principalFromContext(ctx context.Context) auth.Principal {
	p, _ := ctx.Value(ctxKeyPrincipal).(auth.Principal)
	return p
}

func hostIDFor(requestID string) string {
	sum := sha256.Sum256([]byte("tg-s3:" + requestID))
	return hex.EncodeToString(sum[:16])
}

// Server implements the S3-compatible HTTP API.
type Server struct {
	Core              *core.Service
	Auth              *auth.Service
	Region            string
	VirtualHostDomain string
	PublicEndpoint    string
	Logger            *slog.Logger
	Now               func() time.Time
	Metrics           *observability.Metrics
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// ServeHTTP routes and authenticates all S3 requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := uuid.NewString()
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyRequestID, reqID))
	w.Header().Set("x-amz-request-id", reqID)
	w.Header().Set("x-amz-id-2", hostIDFor(reqID))
	w.Header().Set("Server", "tg-s3")

	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			s.log().Error("s3 handler panic", "request_id", reqID, "panic", rec)
			if !sw.wrote {
				s.writeError(sw, r, errInternal(), r.Method == http.MethodHead)
			}
		}
		if s.log() != nil {
			level := slog.LevelDebug
			if sw.status >= 500 {
				level = slog.LevelError
			} else if sw.status >= 400 {
				level = slog.LevelWarn
			}
			s.log().Log(r.Context(), level, "s3 request",
				"request_id", reqID,
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"bytes", sw.bytes,
				"duration_ms", time.Since(start).Milliseconds())
		}
		if s.Metrics != nil {
			status := strconv.Itoa(sw.status/100) + "xx"
			s.Metrics.S3Requests.WithLabelValues(r.Method, status).Inc()
			s.Metrics.S3BytesOut.Add(float64(sw.bytes))
			if (r.Method == http.MethodPut || r.Method == http.MethodPost) && r.ContentLength > 0 {
				s.Metrics.S3BytesIn.Add(float64(r.ContentLength))
			}
		}
	}()

	if err := s.authenticate(sw, r); err != nil {
		if ae, ok := err.(*s3Error); ok {
			s.writeError(sw, r, ae, r.Method == http.MethodHead)
		} else {
			s.writeError(sw, r, s.mapError(err), r.Method == http.MethodHead)
		}
		return
	}
	s.route(sw, r)
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
}

func (w *statusWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (s *Server) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) error {
	parsed, err := sigv4.Parse(r, s.now(), s.Region, "s3")
	if err != nil {
		return s.mapError(err)
	}
	principal, err := s.Auth.AuthenticateAccessKey(r.Context(), parsed.AccessKeyID)
	if err != nil {
		if errors.Is(err, auth.ErrAccessDenied) {
			return &s3Error{Status: http.StatusForbidden, Code: "InvalidAccessKeyId", Message: "The AWS Access Key Id you provided does not exist in our records."}
		}
		return s.mapError(err)
	}
	if !parsed.Verify(principal.SecretKey) {
		return errSignatureMismatch()
	}

	// Wrap the body for payload hash, streaming chunk signature, and checksum verification.
	if r.Body != nil {
		r.Body = io.NopCloser(wrapPayloadVerifier(r.Body, parsed, r.Header))
	}
	if parsed.IsStreaming() {
		decoded := int64(-1)
		if v := r.Header.Get("X-Amz-Decoded-Content-Length"); v != "" {
			n, err := parseNonNegativeInt(strings.TrimSpace(v))
			if err != nil {
				return &s3Error{Status: http.StatusBadRequest, Code: "InvalidRequest", Message: "Invalid x-amz-decoded-content-length header."}
			}
			decoded = n
		}
		r.ContentLength = decoded
	}

	ctx := context.WithValue(r.Context(), ctxKeyPrincipal, principal)
	ctx = context.WithValue(ctx, ctxKeyAuth, parsed)
	*r = *r.WithContext(ctx)
	return nil
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	var bucket, key string
	virtual := false
	host := stripPort(r.Host)
	if s.VirtualHostDomain != "" && strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(s.VirtualHostDomain)) {
		bucket = strings.TrimSuffix(strings.ToLower(host), "."+strings.ToLower(s.VirtualHostDomain))
		key = strings.TrimPrefix(path, "/")
		virtual = true
	} else {
		trimmed := strings.TrimPrefix(path, "/")
		if trimmed != "" {
			if idx := strings.IndexByte(trimmed, '/'); idx < 0 {
				bucket = trimmed
			} else {
				bucket = trimmed[:idx]
				key = trimmed[idx+1:]
			}
		}
	}

	q := r.URL.Query()
	if bucket == "" {
		if r.Method == http.MethodGet {
			s.handleListBuckets(w, r)
			return
		}
		s.writeError(w, r, errMethodNotAllowed(), r.Method == http.MethodHead)
		return
	}
	// Bucket operations have no object key (virtual-host "/" is also bucket-level).
	if key == "" {
		s.routeBucket(w, r, bucket, q)
		return
	}
	_ = virtual
	s.routeObject(w, r, bucket, key, q)
}

func (s *Server) routeBucket(w http.ResponseWriter, r *http.Request, bucket string, q map[string][]string) {
	switch r.Method {
	case http.MethodGet:
		switch {
		case qHas(q, "location"):
			s.handleGetBucketLocation(w, r, bucket)
		case qHas(q, "versioning"):
			s.handleGetBucketVersioning(w, r, bucket)
		case qHas(q, "uploads"):
			s.handleListMultipartUploads(w, r, bucket, q)
		case qGet(q, "list-type") == "2":
			s.handleListObjectsV2(w, r, bucket, q)
		default:
			s.handleListObjectsV1(w, r, bucket, q)
		}
	case http.MethodPut:
		s.handleCreateBucket(w, r, bucket)
	case http.MethodHead:
		s.handleHeadBucket(w, r, bucket)
	case http.MethodDelete:
		s.handleDeleteBucket(w, r, bucket)
	case http.MethodPost:
		if qHas(q, "delete") {
			s.handleDeleteObjects(w, r, bucket)
		} else {
			s.writeError(w, r, errNotImplemented(), false)
		}
	default:
		s.writeError(w, r, errMethodNotAllowed(), r.Method == http.MethodHead)
	}
}

func (s *Server) routeObject(w http.ResponseWriter, r *http.Request, bucket, key string, q map[string][]string) {
	switch r.Method {
	case http.MethodPut:
		switch {
		case qHas(q, "partNumber") || qHas(q, "uploadId"):
			s.handleUploadPart(w, r, bucket, key, q)
		case r.Header.Get("X-Amz-Copy-Source") != "":
			s.handleCopyObject(w, r, bucket, key, q)
		default:
			s.handlePutObject(w, r, bucket, key)
		}
	case http.MethodPost:
		switch {
		case qHas(q, "uploads"):
			s.handleCreateMultipartUpload(w, r, bucket, key)
		case qHas(q, "uploadId"):
			s.handleCompleteMultipartUpload(w, r, bucket, key, q)
		default:
			s.writeError(w, r, errNotImplemented(), false)
		}
	case http.MethodGet:
		if qHas(q, "uploadId") {
			s.handleListParts(w, r, bucket, key, q)
			return
		}
		if qHas(q, "acl") || qHas(q, "tagging") || qHas(q, "torrent") {
			s.writeError(w, r, errNotImplemented(), false)
			return
		}
		s.handleGetObject(w, r, bucket, key)
	case http.MethodHead:
		s.handleHeadObject(w, r, bucket, key)
	case http.MethodDelete:
		if qHas(q, "uploadId") {
			s.handleAbortMultipartUpload(w, r, bucket, key, q)
			return
		}
		if qHas(q, "tagging") {
			s.writeError(w, r, errNotImplemented(), false)
			return
		}
		s.handleDeleteObject(w, r, bucket, key)
	default:
		s.writeError(w, r, errMethodNotAllowed(), r.Method == http.MethodHead)
	}
}

// resolveBucketAccess checks bucket existence and tenant ownership.
func (s *Server) resolveBucketAccess(ctx context.Context, bucketName string) (core.Bucket, error) {
	b, err := s.Core.GetBucket(ctx, bucketName)
	if err != nil {
		if errors.Is(err, core.ErrBucketNotFound) {
			return core.Bucket{}, errNoSuchBucket()
		}
		return core.Bucket{}, err
	}
	p := principalFromContext(ctx)
	if b.OwnerUserID == nil || *b.OwnerUserID != p.UserID {
		return core.Bucket{}, errAccessDeniedS3()
	}
	return b, nil
}

func (s *Server) audit(r *http.Request, action, resourceType, resourceID string, metadata map[string]any) {
	p := principalFromContext(r.Context())
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["access_key_id"] = p.AccessKeyID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Core.RecordAudit(ctx, "s3:"+p.AccessKeyID, action, resourceType, resourceID, metadata); err != nil {
		s.log().Warn("write audit event failed", "action", action, "error", err.Error())
	}
}

func qHas(q map[string][]string, key string) bool {
	_, ok := q[key]
	return ok
}

func qGet(q map[string][]string, key string) string {
	if v := q[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}
