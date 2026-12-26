package s3

import (
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

func (s *Server) handleCreateMultipartUpload(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	userMeta, err := extractUserMetadata(r.Header)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	sess, err := s.Core.CreateMultipartUpload(r.Context(), bucket, key, r.Header.Get("Content-Type"), userMeta)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	writeXML(w, http.StatusOK, InitiateMultipartUploadResult{
		Xmlns:    s3XMLNS,
		Bucket:   bucket,
		Key:      key,
		UploadID: sess.UploadID,
	})
}

func (s *Server) handleUploadPart(w http.ResponseWriter, r *http.Request, bucket, key string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	uploadID := qGet(q, "uploadId")
	if uploadID == "" {
		s.writeError(w, r, errInvalidArgument("uploadId is required."), false)
		return
	}
	partNumberStr := qGet(q, "partNumber")
	partNumber, err := strconv.Atoi(partNumberStr)
	if err != nil || partNumber < 1 {
		s.writeError(w, r, errInvalidArgument("Part number must be an integer between 1 and 10000, inclusive."), false)
		return
	}
	contentMD5, err := parseContentMD5(r.Header.Get("Content-MD5"))
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	part, err := s.Core.UploadPart(r.Context(), bucket, key, uploadID, partNumber, r.Body, r.ContentLength, contentMD5)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	w.Header().Set("ETag", quoteETag(part.ETag))
	writeEmpty(w, http.StatusOK)
}

func (s *Server) handleCompleteMultipartUpload(w http.ResponseWriter, r *http.Request, bucket, key string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	uploadID := qGet(q, "uploadId")
	if uploadID == "" {
		s.writeError(w, r, errInvalidArgument("uploadId is required."), false)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024+1))
	if err != nil {
		s.writeError(w, r, errInvalidArgument("Could not read request body."), false)
		return
	}
	if len(body) > 8*1024*1024 {
		s.writeError(w, r, errMalformedXML(), false)
		return
	}
	var req CompleteMultipartUpload
	if err := xml.Unmarshal(body, &req); err != nil {
		s.writeError(w, r, errMalformedXML(), false)
		return
	}
	parts := make([]core.CompletedPart, 0, len(req.Parts))
	for _, p := range req.Parts {
		parts = append(parts, core.CompletedPart{PartNumber: p.PartNumber, ETag: p.ETag})
	}
	obj, err := s.Core.CompleteMultipartUpload(r.Context(), bucket, key, uploadID, parts)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	location := s.publicEndpoint() + "/" + bucket + "/" + sigv4EscapePath(key)
	writeXML(w, http.StatusOK, CompleteMultipartUploadResult{
		Xmlns:    s3XMLNS,
		Location: location,
		Bucket:   bucket,
		Key:      key,
		ETag:     quoteETag(obj.ETag),
	})
}

func (s *Server) publicEndpoint() string {
	if s.PublicEndpoint != "" {
		return strings.TrimRight(s.PublicEndpoint, "/")
	}
	return "http://localhost:9000"
}

func sigv4EscapePath(path string) string {
	// Reuse the S3 path encoding rules (preserve '/').
	return percentEncodeS3(path)
}

func (s *Server) handleAbortMultipartUpload(w http.ResponseWriter, r *http.Request, bucket, key string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	uploadID := qGet(q, "uploadId")
	if uploadID == "" {
		s.writeError(w, r, errInvalidArgument("uploadId is required."), false)
		return
	}
	if err := s.Core.AbortMultipartUpload(r.Context(), bucket, key, uploadID); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	writeEmpty(w, http.StatusNoContent)
}

func (s *Server) handleListParts(w http.ResponseWriter, r *http.Request, bucket, key string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	uploadID := qGet(q, "uploadId")
	if uploadID == "" {
		s.writeError(w, r, errInvalidArgument("uploadId is required."), false)
		return
	}
	maxParts := 1000
	if raw := qGet(q, "max-parts"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			s.writeError(w, r, errInvalidArgument("max-parts must be a non-negative integer."), false)
			return
		}
		if n > 0 && n < 1000 {
			maxParts = n
		}
	}
	marker := 0
	if raw := qGet(q, "part-number-marker"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			s.writeError(w, r, errInvalidArgument("part-number-marker must be a non-negative integer."), false)
			return
		}
		marker = n
	}
	parts, truncated, nextMarker, err := s.Core.ListParts(r.Context(), bucket, key, uploadID, marker, maxParts)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	resp := ListPartsResult{
		Xmlns:                s3XMLNS,
		Bucket:               bucket,
		Key:                  key,
		UploadID:             uploadID,
		PartNumberMarker:     marker,
		NextPartNumberMarker: nextMarker,
		MaxParts:             maxParts,
		IsTruncated:          truncated,
	}
	for _, p := range parts {
		resp.Parts = append(resp.Parts, PartEntry{
			PartNumber:   p.PartNumber,
			LastModified: s3Time(p.LastModified),
			ETag:         quoteETag(p.ETag),
			Size:         p.Size,
		})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleListMultipartUploads(w http.ResponseWriter, r *http.Request, bucket string, q map[string][]string) {
	if _, err := s.resolveBucketAccess(r.Context(), bucket); err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	maxUploads := 1000
	if raw := qGet(q, "max-uploads"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			s.writeError(w, r, errInvalidArgument("max-uploads must be a non-negative integer."), false)
			return
		}
		if n > 0 && n < 1000 {
			maxUploads = n
		}
	}
	prefix := qGet(q, "prefix")
	keyMarker := qGet(q, "key-marker")
	uploadIDMarker := qGet(q, "upload-id-marker")
	uploads, truncated, nextKey, nextUploadID, err := s.Core.ListMultipartUploads(r.Context(), bucket, prefix, keyMarker, uploadIDMarker, maxUploads)
	if err != nil {
		s.writeError(w, r, s.mapError(err), false)
		return
	}
	principal := principalFromContext(r.Context())
	owner := Owner{ID: principal.UserID.String(), DisplayName: principal.Email}
	resp := ListMultipartUploadsResult{
		Xmlns:              s3XMLNS,
		Bucket:             bucket,
		KeyMarker:          keyMarker,
		UploadIDMarker:     uploadIDMarker,
		NextKeyMarker:      nextKey,
		NextUploadIDMarker: nextUploadID,
		MaxUploads:         maxUploads,
		IsTruncated:        truncated,
	}
	for _, u := range uploads {
		resp.Uploads = append(resp.Uploads, UploadSummary{
			Key:          u.Key,
			UploadID:     u.UploadID,
			Initiator:    owner,
			Owner:        owner,
			StorageClass: "STANDARD",
			Initiated:    s3Time(u.Initiated),
		})
	}
	writeXML(w, http.StatusOK, resp)
}
