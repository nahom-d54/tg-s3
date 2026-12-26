package s3

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

const maxUserMetadataBytes = 8 * 1024

func extractUserMetadata(h http.Header) (map[string]string, error) {
	out := map[string]string{}
	size := 0
	for k, values := range h {
		lk := strings.ToLower(k)
		if !strings.HasPrefix(lk, "x-amz-meta-") {
			continue
		}
		name := strings.TrimPrefix(lk, "x-amz-meta-")
		if name == "" || len(values) == 0 {
			continue
		}
		val := strings.Join(values, ",")
		size += len(name) + len(val)
		if size > maxUserMetadataBytes {
			return nil, &s3Error{Status: http.StatusBadRequest, Code: "MetadataTooLarge", Message: "Your metadata headers exceed the maximum allowed metadata size."}
		}
		out[name] = val
	}
	return out, nil
}

func normalizeETagHeaderValue(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "W/")
	return strings.Trim(s, `"`)
}

func etagMatchesList(headerVal, etag string) bool {
	want := normalizeETagHeaderValue(etag)
	for _, part := range strings.Split(headerVal, ",") {
		p := strings.TrimSpace(part)
		if p == "*" {
			return true
		}
		if normalizeETagHeaderValue(p) == want {
			return true
		}
	}
	return false
}

type getConditionResult int

const (
	conditionProceed getConditionResult = iota
	conditionNotModified
	conditionPreconditionFailed
)

func evaluateGetConditions(r *http.Request, etag string, lastModified time.Time) getConditionResult {
	lm := lastModified.UTC().Truncate(time.Second)
	ifMatch := r.Header.Get("If-Match")
	if ifMatch != "" {
		if !etagMatchesList(ifMatch, etag) {
			return conditionPreconditionFailed
		}
	} else if ius := r.Header.Get("If-Unmodified-Since"); ius != "" {
		if t, err := http.ParseTime(ius); err == nil && lm.After(t.UTC()) {
			return conditionPreconditionFailed
		}
	}
	ifNoneMatch := r.Header.Get("If-None-Match")
	if ifNoneMatch != "" {
		if etagMatchesList(ifNoneMatch, etag) {
			return conditionNotModified
		}
	} else if ims := r.Header.Get("If-Modified-Since"); ims != "" {
		if t, err := http.ParseTime(ims); err == nil && !lm.After(t.UTC()) {
			return conditionNotModified
		}
	}
	return conditionProceed
}

func setObjectResponseHeaders(h http.Header, obj core.Object, contentLength int64, contentRange string) {
	h.Set("Content-Type", obj.ContentType)
	h.Set("ETag", quoteETag(obj.ETag))
	h.Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	h.Set("Content-Length", strconvFormatInt(contentLength))
	if contentRange != "" {
		h.Set("Content-Range", contentRange)
	}
	for k, v := range obj.UserMetadata {
		h.Set("X-Amz-Meta-"+k, v)
	}
}

func strconvFormatInt(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	userMeta, err := extractUserMetadata(r.Header)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	contentMD5, err := parseContentMD5(r.Header.Get("Content-MD5"))
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	in := core.PutInput{
		BucketName:      bucket,
		Key:             key,
		Body:            r.Body,
		ContentLength:   r.ContentLength,
		ContentType:     r.Header.Get("Content-Type"),
		UserMetadata:    userMeta,
		ContentMD5:      contentMD5,
		IfNoneMatchStar: strings.TrimSpace(r.Header.Get("If-None-Match")) == "*",
		IfMatch:         r.Header.Get("If-Match"),
	}
	obj, err := s.Core.PutObject(r.Context(), in)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	w.Header().Set("ETag", quoteETag(obj.ETag))
	writeEmpty(w, http.StatusOK)
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	obj, err := s.Core.GetObject(r.Context(), bucket, key)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	switch evaluateGetConditions(r, obj.ETag, obj.UpdatedAt) {
	case conditionPreconditionFailed:
		s.writeError(w, r, &s3Error{Status: http.StatusPreconditionFailed, Code: "PreconditionFailed", Message: "At least one of the pre-conditions you specified did not hold."}, false)
		return
	case conditionNotModified:
		w.Header().Set("ETag", quoteETag(obj.ETag))
		w.Header().Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusNotModified)
		return
	}

	offset, length := int64(0), obj.Size
	status := http.StatusOK
	contentRange := ""
	if rangeHeader := r.Header.Get("Range"); rangeHeader != "" {
		br, err := parseRange(rangeHeader, obj.Size)
		if err != nil {
			w.Header().Set("Content-Range", "bytes */"+strconvFormatInt(obj.Size))
			s.writeError(w, r, &s3Error{Status: http.StatusRequestedRangeNotSatisfiable, Code: "InvalidRange", Message: "The requested range is not satisfiable."}, false)
			return
		}
		offset, length = br.Offset, br.Length
		status = http.StatusPartialContent
		contentRange = "bytes " + strconvFormatInt(br.Offset) + "-" + strconvFormatInt(br.Offset+br.Length-1) + "/" + strconvFormatInt(obj.Size)
	}

	headers := http.Header{}
	setObjectResponseHeaders(headers, obj, length, contentRange)
	if length == 0 {
		for k, vs := range headers {
			w.Header()[k] = vs
		}
		w.WriteHeader(status)
		return
	}

	committed := false
	commit := func() {
		if committed {
			return
		}
		for k, vs := range headers {
			w.Header()[k] = vs
		}
		w.WriteHeader(status)
		committed = true
	}
	lw := &lazyCommitWriter{ResponseWriter: w, commit: commit}
	if err := s.Core.StreamRange(r.Context(), obj, lw, offset, length); err != nil {
		if !committed {
			s.writeError(w, r, s.mapError(err), false)
			return
		}
		s.log().Error("object stream aborted after response headers were sent",
			"request_id", requestIDFromContext(r.Context()), "bucket", bucket, "key", key, "error", err.Error())
		panic(http.ErrAbortHandler)
	}
	commit()
}

type lazyCommitWriter struct {
	http.ResponseWriter
	commit func()
}

func (l *lazyCommitWriter) Write(p []byte) (int, error) {
	l.commit()
	return l.ResponseWriter.Write(p)
}

func (s *Server) handleHeadObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), true)
		return
	}
	obj, err := s.Core.HeadObject(r.Context(), bucket, key)
	if err != nil {
		s.writeError(w, r, s.mapError(err), true)
		return
	}
	switch evaluateGetConditions(r, obj.ETag, obj.UpdatedAt) {
	case conditionPreconditionFailed:
		s.writeError(w, r, &s3Error{Status: http.StatusPreconditionFailed, Code: "PreconditionFailed", Message: "At least one of the pre-conditions you specified did not hold."}, true)
		return
	case conditionNotModified:
		w.Header().Set("ETag", quoteETag(obj.ETag))
		w.Header().Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusNotModified)
		return
	}
	offset, length := int64(0), obj.Size
	status := http.StatusOK
	contentRange := ""
	if rangeHeader := r.Header.Get("Range"); rangeHeader != "" {
		br, err := parseRange(rangeHeader, obj.Size)
		if err != nil {
			w.Header().Set("Content-Range", "bytes */"+strconvFormatInt(obj.Size))
			s.writeError(w, r, &s3Error{Status: http.StatusRequestedRangeNotSatisfiable, Code: "InvalidRange", Message: "The requested range is not satisfiable."}, true)
			return
		}
		offset, length = br.Offset, br.Length
		status = http.StatusPartialContent
		contentRange = "bytes " + strconvFormatInt(br.Offset) + "-" + strconvFormatInt(br.Offset+br.Length-1) + "/" + strconvFormatInt(obj.Size)
	}
	_ = offset
	headers := http.Header{}
	setObjectResponseHeaders(headers, obj, length, contentRange)
	for k, vs := range headers {
		w.Header()[k] = vs
	}
	w.WriteHeader(status)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	deleted, err := s.Core.DeleteObject(r.Context(), bucket, key)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	if deleted != nil {
		s.audit(r, "object.deleted", "object", bucket+"/"+key, nil)
	}
	writeEmpty(w, http.StatusNoContent)
}

func parseCopySource(raw string) (bucket, key string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errInvalidArgument("The x-amz-copy-source header is empty.")
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", "", errInvalidArgument("The x-amz-copy-source header is not valid URL encoding.")
	}
	decoded = strings.TrimPrefix(decoded, "/")
	idx := strings.IndexByte(decoded, '/')
	if idx <= 0 || idx == len(decoded)-1 {
		return "", "", errInvalidArgument("The x-amz-copy-source header must contain a bucket and key.")
	}
	return decoded[:idx], decoded[idx+1:], nil
}

func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, bucket, key string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	srcBucket, srcKey, err := parseCopySource(r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	if _, err := s.resolveBucketAccess(r.Context(), srcBucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	src, err := s.Core.GetObject(r.Context(), srcBucket, srcKey)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	directive := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Metadata-Directive")))
	if directive == "" {
		directive = "COPY"
	}
	contentType := src.ContentType
	userMeta := src.UserMetadata
	switch directive {
	case "COPY":
	case "REPLACE":
		contentType = r.Header.Get("Content-Type")
		userMeta, err = extractUserMetadata(r.Header)
		if err != nil {
			s.writeError(w, r, s.mapError(err), false)
			return
		}
	default:
		s.writeError(w, r, errInvalidArgument("Unknown x-amz-metadata-directive value."), false)
		return
	}

	pr, pw := io.Pipe()
	copyDone := make(chan struct{})
	ctx := r.Context()
	go func() {
		defer close(copyDone)
		streamErr := s.Core.StreamRange(ctx, src, pw, 0, src.Size)
		_ = pw.CloseWithError(streamErr)
	}()
	out, putErr := s.Core.PutObject(ctx, core.PutInput{
		BucketName:      bucket,
		Key:             key,
		Body:            pr,
		ContentLength:   src.Size,
		ContentType:     contentType,
		UserMetadata:    userMeta,
		IfNoneMatchStar: strings.TrimSpace(r.Header.Get("If-None-Match")) == "*",
		IfMatch:         r.Header.Get("If-Match"),
	})
	if putErr != nil {
		_ = pr.CloseWithError(putErr)
	} else {
		_ = pr.Close()
	}
	<-copyDone
	if putErr != nil {
		s.writeError(w, r, s.mapError(putErr), false)
		return
	}
	writeXML(w, http.StatusOK, CopyObjectResult{
		Xmlns:        s3XMLNS,
		ETag:         quoteETag(out.ETag),
		LastModified: s3Time(out.UpdatedAt),
	})
}
