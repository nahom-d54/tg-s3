package s3

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

const s3TimeFormat = "2006-01-02T15:04:05.000Z"

func s3Time(t time.Time) string { return t.UTC().Format(s3TimeFormat) }

func quoteETag(etag string) string {
	if strings.HasPrefix(etag, `"`) && strings.HasSuffix(etag, `"`) {
		return etag
	}
	return `"` + etag + `"`
}

func validBucketName(name string) bool {
	if len(name) < 3 || len(name) > 63 {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	prev := byte(0)
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return false
		}
		if i == 0 || i == len(name)-1 {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
		}
		if (prev == '.' && c == '-') || (prev == '-' && c == '.') {
			return false
		}
		prev = c
	}
	if ip := net.ParseIP(name); ip != nil {
		return false
	}
	return true
}

func parseContentMD5(header string) ([]byte, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(header)
	if err != nil || len(raw) != md5.Size {
		return nil, &s3Error{Status: http.StatusBadRequest, Code: "InvalidDigest", Message: "The Content-MD5 you specified is not valid."}
	}
	return raw, nil
}

func (s *Server) resolveBucket(ctx context.Context, bucketName string) (core.Bucket, error) {
	return s.resolveBucketAccess(ctx, bucketName)
}

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	principal := principalFromContext(r.Context())
	buckets, err := s.Core.ListBuckets(r.Context(), &principal.UserID)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	resp := ListAllMyBucketsResult{
		Xmlns: s3XMLNS,
		Owner: Owner{ID: principal.UserID.String(), DisplayName: principal.Email},
	}
	for _, b := range buckets {
		resp.Buckets.Bucket = append(resp.Buckets.Bucket, BucketEntry{
			Name:         b.Name,
			CreationDate: s3Time(b.CreatedAt),
		})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	if !validBucketName(bucket) {
		s.writeError(w, r, &s3Error{Status: http.StatusBadRequest, Code: "InvalidBucketName", Message: "The specified bucket is not valid."}, false)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024+1))
	if err != nil {
		s.writeError(w, r, &s3Error{Status: http.StatusBadRequest, Code: "InvalidRequest", Message: "Could not read request body."}, false)
		return
	}
	if len(body) > 64*1024 {
		s.writeError(w, r, &s3Error{Status: http.StatusBadRequest, Code: "MalformedXML", Message: "CreateBucketConfiguration is too large."}, false)
		return
	}
	region := s.Region
	if len(strings.TrimSpace(string(body))) > 0 {
		var cfg CreateBucketConfiguration
		if err := xml.Unmarshal(body, &cfg); err != nil {
			s.writeError(w, r, errMalformedXML(), false)
			return
		}
		if strings.TrimSpace(cfg.LocationConstraint) != "" {
			region = strings.TrimSpace(cfg.LocationConstraint)
		}
	}
	principal := principalFromContext(r.Context())
	if _, err := s.Core.CreateBucket(r.Context(), &principal.UserID, bucket, region); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	s.audit(r, "bucket.created", "bucket", bucket, map[string]any{"region": region})
	w.Header().Set("Location", "/"+bucket)
	writeEmpty(w, http.StatusOK)
}

func (s *Server) handleHeadBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), true)
		return
	}
	w.Header().Set("x-amz-bucket-region", s.Region)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	if err := s.Core.DeleteBucket(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	s.audit(r, "bucket.deleted", "bucket", bucket, nil)
	writeEmpty(w, http.StatusNoContent)
}

func (s *Server) handleGetBucketLocation(w http.ResponseWriter, r *http.Request, bucket string) {
	b, err := s.resolveBucketAccess(r.Context(), bucket)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	writeXML(w, http.StatusOK, LocationConstraint{Xmlns: s3XMLNS, Value: b.Region})
}

func (s *Server) handleGetBucketVersioning(w http.ResponseWriter, r *http.Request, bucket string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	writeXML(w, http.StatusOK, VersioningConfiguration{Xmlns: s3XMLNS})
}

func (s *Server) handleListObjectsV2(w http.ResponseWriter, r *http.Request, bucket string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	maxKeys, err := parseMaxKeys(qGet(q, "max-keys"), 1000)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	encodingType := qGet(q, "encoding-type")
	if encodingType != "" && encodingType != "url" {
		s.writeError(w, r, errInvalidArgument("Invalid Encoding Method specified in Request"), false)
		return
	}
	in := core.ListObjectsInput{
		BucketName:        bucket,
		Prefix:            qGet(q, "prefix"),
		Delimiter:         qGet(q, "delimiter"),
		StartAfter:        qGet(q, "start-after"),
		ContinuationToken: qGet(q, "continuation-token"),
		MaxKeys:           maxKeys,
	}
	encode := encodingType == "url"
	if maxKeys == 0 {
		resp := ListBucketResult{
			Xmlns:             s3XMLNS,
			Name:              bucket,
			Prefix:            maybeEncode(in.Prefix, encode),
			Delimiter:         maybeEncode(in.Delimiter, encode),
			MaxKeys:           0,
			KeyCount:          0,
			IsTruncated:       false,
			ContinuationToken: in.ContinuationToken,
			StartAfter:        maybeEncode(in.StartAfter, encode),
			EncodingType:      encodingType,
		}
		writeXML(w, http.StatusOK, resp)
		return
	}
	res, err := s.Core.ListObjectsV2(r.Context(), in)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	resp := ListBucketResult{
		Xmlns:                 s3XMLNS,
		Name:                  bucket,
		Prefix:                maybeEncode(res.Prefix, encode),
		Delimiter:             maybeEncode(res.Delimiter, encode),
		MaxKeys:               res.MaxKeys,
		KeyCount:              res.KeyCount,
		IsTruncated:           res.IsTruncated,
		ContinuationToken:     in.ContinuationToken,
		NextContinuationToken: res.NextContinuationToken,
		StartAfter:            maybeEncode(in.StartAfter, encode),
		EncodingType:          encodingType,
	}
	for _, o := range res.Objects {
		resp.Contents = append(resp.Contents, ObjectEntry{
			Key:          maybeEncode(o.Key, encode),
			LastModified: s3Time(o.LastModified),
			ETag:         quoteETag(o.ETag),
			Size:         o.Size,
			StorageClass: "STANDARD",
		})
	}
	for _, p := range res.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, CommonPrefix{Prefix: maybeEncode(p, encode)})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleListObjectsV1(w http.ResponseWriter, r *http.Request, bucket string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	maxKeys, err := parseMaxKeys(qGet(q, "max-keys"), 1000)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	encodingType := qGet(q, "encoding-type")
	if encodingType != "" && encodingType != "url" {
		s.writeError(w, r, errInvalidArgument("Invalid Encoding Method specified in Request"), false)
		return
	}
	marker := qGet(q, "marker")
	encode := encodingType == "url"
	resp := ListBucketResultV1{
		Xmlns:        s3XMLNS,
		Name:         bucket,
		Prefix:       maybeEncode(qGet(q, "prefix"), encode),
		Marker:       maybeEncode(marker, encode),
		MaxKeys:      maxKeys,
		Delimiter:    maybeEncode(qGet(q, "delimiter"), encode),
		EncodingType: encodingType,
	}
	if maxKeys == 0 {
		writeXML(w, http.StatusOK, resp)
		return
	}
	res, err := s.Core.ListObjectsV2(r.Context(), core.ListObjectsInput{
		BucketName: bucket,
		Prefix:     qGet(q, "prefix"),
		Delimiter:  qGet(q, "delimiter"),
		StartAfter: marker,
		MaxKeys:    maxKeys,
	})
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	resp.IsTruncated = res.IsTruncated
	if res.IsTruncated {
		resp.NextMarker = maybeEncode(res.NextMarker, encode)
	}
	for _, o := range res.Objects {
		resp.Contents = append(resp.Contents, ObjectEntry{
			Key:          maybeEncode(o.Key, encode),
			LastModified: s3Time(o.LastModified),
			ETag:         quoteETag(o.ETag),
			Size:         o.Size,
			StorageClass: "STANDARD",
		})
	}
	for _, p := range res.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, CommonPrefix{Prefix: maybeEncode(p, encode)})
	}
	writeXML(w, http.StatusOK, resp)
}

func parseMaxKeys(raw string, def int) (int, error) {
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, errInvalidArgument("Argument max-keys must be a non-negative integer.")
	}
	if n > 1000 {
		n = 1000
	}
	return n, nil
}

func maybeEncode(s string, encode bool) string {
	if !encode {
		return s
	}
	return percentEncodeS3(s)
}

func percentEncodeS3(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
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

func (s *Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	b, err := s.resolveBucketAccess(r.Context(), bucket)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024+1))
	if err != nil {
		s.writeError(w, r, errInvalidArgument("Could not read request body."), false)
		return
	}
	if len(body) > 2*1024*1024 {
		s.writeError(w, r, errMalformedXML(), false)
		return
	}
	if md5Header := r.Header.Get("Content-MD5"); md5Header != "" {
		expected, err := parseContentMD5(md5Header)
		if err != nil {
			s.writeError(w, r, s.mapError(err), false)
			return
		}
		sum := md5.Sum(body)
		if !equalDigest(expected, sum[:]) {
			s.writeError(w, r, &s3Error{Status: http.StatusBadRequest, Code: "BadDigest", Message: "The Content-MD5 you specified did not match what we received."}, false)
			return
		}
	}
	var req DeleteRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		s.writeError(w, r, errMalformedXML(), false)
		return
	}
	if len(req.Objects) == 0 || len(req.Objects) > 1000 {
		s.writeError(w, r, errMalformedXML(), false)
		return
	}
	resp := DeleteResult{Xmlns: s3XMLNS}
	for _, obj := range req.Objects {
		key := obj.Key
		if key == "" || len(key) > 1024 {
			resp.Errors = append(resp.Errors, DeleteError{Key: key, Code: "InvalidArgument", Message: "Invalid object key."})
			continue
		}
		if _, err := s.Core.DeleteObject(r.Context(), b.Name, key); err != nil {
			se := s.mapError(err)
			resp.Errors = append(resp.Errors, DeleteError{Key: key, Code: se.Code, Message: se.Message})
			continue
		}
		s.audit(r, "object.deleted", "object", b.Name+"/"+key, nil)
		if !req.Quiet {
			resp.Deleted = append(resp.Deleted, DeletedObject{Key: key})
		}
	}
	writeXML(w, http.StatusOK, resp)
}

func equalDigest(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

var _ = errors.Is
